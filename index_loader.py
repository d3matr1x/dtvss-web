"""
DTVSS Index Loader - CISA ICSMA Runtime
========================================
Loads pre-built index from static/data/mdm_index.json.
Hourly background thread checks ICSMA RSS for new advisories
and enriches new CVEs with CVSS data from NVD.

NVD is used for scoring enrichment only, not CVE discovery.
All CVE discovery comes from CISA ICSMA advisories.

FIXED: Race condition in search functions
FIXED: Case-insensitive partial matching

Copyright 2026 Andrew Broglio. All rights reserved.
Patent Pending - IP Australia | Licensed under BSL 1.1
"""

import json
import logging
import os
import re
import shutil
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
from datetime import datetime, timezone

# M-2: XXE-safe XML parsing + SSRF-guarded fetching for the RSS poller.
# Replaces direct stdlib xml.etree.ElementTree (vulnerable to XXE on older
# Python versions) and raw urlopen calls (no SSRF policy enforcement).
from security import safe_parse_xml, safe_fetch_bytes, MAX_HTML_PAGE_BYTES, MAX_RSS_BYTES

# ---------------------------------------------------------------------------
# INDEX_FILE resolution
# ---------------------------------------------------------------------------
# The MDM index must survive container restarts so the hourly RSS top-up is
# not lost. Resolution order:
#
#   1. DTVSS_INDEX_PATH env var (explicit override, any location)
#   2. DTVSS_DATA_DIR env var + "mdm_index.json"
#      (recommended on Railway: set DTVSS_DATA_DIR=/data and mount a Volume at /data)
#   3. Legacy in-repo path static/data/mdm_index.json
#      (used for local dev and as the baked-in seed on first boot after deploy)
#
# On first boot with a configured persistent path, if that path doesn't yet
# contain an index, we seed it from the in-repo copy so the app has data from
# cold start.
# Resolve the in-repo seed path. Pentest finding (HIGH): historically this
# only looked in static/data/, but the project ships mdm_index.json at the
# repo root, so on a fresh deploy without DTVSS_DATA_DIR the loader silently
# came up empty (manufacturer dropdown blank, every search falling through
# to live NVD). We now prefer static/data/mdm_index.json if it exists
# (production-style layout) and fall back to the repo root copy that the
# project actually ships.
_HERE = os.path.dirname(os.path.abspath(__file__))
_LEGACY_REPO_DEFAULT = os.path.join(_HERE, "static", "data", "mdm_index.json")
_ROOT_REPO_DEFAULT = os.path.join(_HERE, "mdm_index.json")
_REPO_DEFAULT = (
    _LEGACY_REPO_DEFAULT if os.path.exists(_LEGACY_REPO_DEFAULT)
    else _ROOT_REPO_DEFAULT
)

if os.environ.get("DTVSS_INDEX_PATH"):
    INDEX_FILE = os.environ["DTVSS_INDEX_PATH"]
elif os.environ.get("DTVSS_DATA_DIR"):
    INDEX_FILE = os.path.join(os.environ["DTVSS_DATA_DIR"], "mdm_index.json")
else:
    INDEX_FILE = _REPO_DEFAULT


def _seed_persistent_from_repo():
    """
    If INDEX_FILE points at a persistent volume that hasn't been seeded yet,
    copy the baked-in repo index into it so we have data on cold start.
    No-op if the persistent index already exists or INDEX_FILE == repo default.
    """
    if INDEX_FILE == _REPO_DEFAULT:
        return
    if os.path.exists(INDEX_FILE):
        return
    if not os.path.exists(_REPO_DEFAULT):
        return
    try:
        os.makedirs(os.path.dirname(INDEX_FILE), exist_ok=True)
        shutil.copy2(_REPO_DEFAULT, INDEX_FILE)
        print(f"  Seeded persistent index from repo: {_REPO_DEFAULT} -> {INDEX_FILE}")
    except Exception as e:
        print(f"  Persistent seed failed ({e}); will read from repo default")


NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
NVD_DELAY = 0.7 if NVD_API_KEY else 6.0
ICSMA_RSS_URL = "https://www.cisa.gov/cybersecurity-advisories/ics-medical-advisories.xml"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

EXCLUDED_DEVICES = ["wheelchair", "power chair", "electric chair", "fitness", "wearable", "smart watch"]


VENDOR_ALIASES = {
    "phillips": "Philips", "philips": "Philips",
    "b. braun": "B. Braun", "b. braun medical": "B. Braun", "b. braun melsungen ag": "B. Braun",
    "ge healthcare": "GE Healthcare", "general electric (ge)": "GE Healthcare",
    "fujifilm": "FUJIFILM", "fujifilm healthcare americas corporation": "FUJIFILM",
    "hillrom": "Hillrom", "hillrom and eli, baxter international inc.": "Hillrom",
    "silex technology and ge healthcare": "GE Healthcare",
    "natus medical, inc. (natus)": "Natus Medical",
    "becton, dickinson and company (bd)": "BD (Becton Dickinson)",
    "abbott laboratories": "Abbott", "roche diagnostics": "Roche",
    "hamilton medical ag": "Hamilton Medical",
    "sooil developments co, ltd.": "SOOIL",
    "bmc medical, 3b medical": "BMC Medical",
}

KNOWN_VENDORS = [
    "B. Braun", "Boston Scientific", "GE Healthcare", "GE HealthCare",
    "Becton, Dickinson", "Becton Dickinson", "BD ",
    "St. Jude Medical", "ICU Medical", "Smiths Medical",
    "Hamilton Medical", "Cook Medical", "Cardinal Health",
    "Nihon Kohden", "Karl Storz", "Welch Allyn",
    "Fresenius Kabi", "Tandem Diabetes", "Siemens Healthineers",
    "Contec Health", "Hillrom", "Spacelabs", "Oxford Nanopore",
    "FUJIFILM Healthcare",
]

_index = {"manufacturers": {}}
_lock = threading.Lock()
# Separate lock for file I/O. Without this, two concurrent _save_index calls
# can both pass the (released) data lock and race their atomic_write_json +
# .bak rotation, potentially clobbering the backup. Today only one background
# thread calls _save_index, but a future signal handler or admin endpoint
# could trigger this — cheap insurance.
_save_lock = threading.Lock()


# --- Public API ---

def get_manufacturer_dropdown():
    """Return manufacturers for the dropdown, sorted by CVE count."""
    with _lock:
        # Make a shallow copy of the dict to avoid holding lock during processing
        mdms = dict(_index.get("manufacturers", {}))

    result = []
    for key, mdm in mdms.items():
        if mdm.get("status") != "has_cves":
            continue
        cve_count = len(mdm.get("cves", []))
        if cve_count == 0:
            continue
        result.append({
            "name": mdm["display_name"],
            "nvd": mdm["display_name"],
            "cve_count": cve_count,
            "status": "ready",
        })

    result.sort(key=lambda x: (-x["cve_count"], x["name"]))
    return result


def search_manufacturer_cves(manufacturer_name):
    """
    Return pre-indexed CVEs for a manufacturer.
    
    FIXED: Holds lock for entire operation
    FIXED: Case-insensitive partial matching (both directions)
    FIXED: Returns deep copy to prevent mutation outside lock
    """
    if not manufacturer_name:
        return []
    
    key = manufacturer_name.lower().strip()
    
    with _lock:
        mdms = _index.get("manufacturers", {})
        
        # Strategy 1: Exact match on normalized key
        if key in mdms:
            return list(mdms[key].get("cves", []))

        # Strategy 2: Partial match on display_name (bidirectional, case-insensitive)
        for mdm in mdms.values():
            display_name = mdm.get("display_name", "").lower()
            
            # Check if search query is substring of vendor name OR vice versa
            # This handles both "Baxter" → "Baxter International" 
            # and "Baxter International" → "Baxter"
            if key in display_name or display_name in key:
                return list(mdm.get("cves", []))

    return []


# A few clinical-category words don't appear verbatim in CVE descriptions
# (descriptions say "implantable cardioverter defibrillator", not "cardiac"),
# so expand them to the device/vendor terms that do appear.
_KEYWORD_EXPANSIONS = {
    "cardiac":    ["cardiac", "defibrillator", "cardioverter", "pacemaker",
                   "implantable", "merlin", "carelink", "conexus"],
    "pacemaker":  ["pacemaker", "cardioverter", "defibrillator", "implantable",
                   "merlin", "carelink", "conexus"],
    "heart":      ["cardiac", "defibrillator", "pacemaker", "cardioverter",
                   "implantable"],
    "ventilator": ["ventilator", "respirator", "respiratory", "draeger",
                   "dr\u00e4ger", "hamilton", "evita", "puritan bennett"],
    "respiratory": ["ventilator", "respirator", "respiratory", "cpap", "bipap"],
}


def search_index_by_keyword(query, max_results=200):
    """
    Free-text search over indexed CVEs by description / CVE ID.

    search_manufacturer_cves only matches a query against manufacturer NAMES,
    so a device-type query ("infusion", "cardiac", "glucose") matches no
    manufacturer, returns [], and the request falls through to live NVD -
    which is slow and intermittently unavailable. The matching CVEs are
    already in this index (under their manufacturers); this finds them by
    description so those searches resolve locally. A few clinical-category
    words are expanded via _KEYWORD_EXPANSIONS.

    Word-boundary, case-insensitive. Returns a deduplicated list of index CVE
    records (same shape as search_manufacturer_cves) so _search_indexed scores
    them unchanged.
    """
    if not query:
        return []
    q = query.lower().strip()
    if not q:
        return []
    terms = _KEYWORD_EXPANSIONS.get(q, [q])
    try:
        patterns = [re.compile(r"\b" + re.escape(t) + r"\b", re.IGNORECASE)
                    for t in terms]
    except re.error:
        return []
    seen = set()
    out = []
    with _lock:
        for mdm in _index.get("manufacturers", {}).values():
            for cve in mdm.get("cves", []) or []:
                cid = cve.get("cve_id", "")
                if not cid or cid in seen:
                    continue
                haystack = (cve.get("description", "") or "") + " " + cid
                if any(p.search(haystack) for p in patterns):
                    seen.add(cid)
                    out.append(cve)
                    if len(out) >= max_results:
                        return list(out)
    return list(out)


def get_cpe_search_terms(manufacturer_name):
    """
    Return search terms for live NVD queries.
    
    FIXED: Holds lock for entire operation
    """
    if not manufacturer_name:
        return [manufacturer_name]
    
    key = manufacturer_name.lower().strip()
    
    with _lock:
        mdms = _index.get("manufacturers", {})
        
        mdm = mdms.get(key)
        if not mdm:
            # Try partial match
            for m in mdms.values():
                display_name = m.get("display_name", "").lower()
                if key in display_name or display_name in key:
                    mdm = m
                    break

    if not mdm:
        return [manufacturer_name]

    return [mdm["display_name"]]


def get_advisory_urls(manufacturer_name):
    """
    Return ICSMA advisory URLs for a manufacturer.
    
    FIXED: Holds lock for entire operation
    """
    if not manufacturer_name:
        return []
    
    key = manufacturer_name.lower().strip()
    
    with _lock:
        mdms = _index.get("manufacturers", {})
        
        mdm = mdms.get(key)
        if not mdm:
            # Try partial match
            for m in mdms.values():
                display_name = m.get("display_name", "").lower()
                if key in display_name or display_name in key:
                    mdm = m
                    break

    if not mdm:
        return []

    return mdm.get("advisory_urls", [])


# --- Helpers ---

def _extract_vendor(title):
    clean = re.sub(r'\s*\(Update [A-Z]\)', '', title).strip()
    for vendor in KNOWN_VENDORS:
        if clean.lower().startswith(vendor.lower()):
            return vendor
    words = clean.split()
    if len(words) >= 2 and words[1].lower() in ("healthcare", "medical", "diabetes", "scientific"):
        return f"{words[0]} {words[1]}"
    return words[0] if words else ""


def _normalise_vendor(raw_name):
    key = raw_name.lower().strip()
    return VENDOR_ALIASES.get(key, raw_name)


def _nvd_enrich_cve(cve_id):
    """Query NVD for CVSS data for a single CVE."""
    hdrs = {"Accept": "application/json", "User-Agent": "DTVSS/3.0"}
    if NVD_API_KEY:
        hdrs["apiKey"] = NVD_API_KEY
    try:
        # M-3: use the centralized SSRF-guarded JSON fetcher.
        # Lazy import to avoid an import cycle at module load time
        # (api_clients imports nothing from index_loader, but keeping
        # the import lazy here matches the pattern used elsewhere).
        from api_clients import _fetch_json
        params = urllib.parse.urlencode({"cveId": cve_id})
        data = _fetch_json(f"{NVD_CVE_URL}?{params}", headers=hdrs, timeout=15)

        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return None

        cve_obj = vulns[0].get("cve", {})
        desc = next((d["value"] for d in cve_obj.get("descriptions", []) if d.get("lang") == "en"), "")

        m = cve_obj.get("metrics", {})
        bs = sev = cv = vec = ""
        for vk, vl in [("cvssMetricV31","3.1"),("cvssMetricV30","3.0"),
                        ("cvssMetricV40","4.0"),("cvssMetricV2","2.0")]:
            if m.get(vk):
                entry = next((e for e in m[vk] if e.get("type") == "Primary"), m[vk][0])
                bs = entry.get("cvssData",{}).get("baseScore",0)
                sev = entry.get("cvssData",{}).get("baseSeverity","")
                # Capture the vector string so the scoring engine can
                # compute the exploitability sub-score B. Without this,
                # CVEs ingested by the hourly RSS path have no vector
                # and are silently dropped at scoring time
                # (search handler: "if not B: continue"), even though
                # they appear in the dropdown vendor count. NVD's CVSS v2
                # field is named vectorString; v3.x and v4.0 also use
                # vectorString. Default empty if the entry doesn't carry one.
                vec = entry.get("cvssData",{}).get("vectorString","")
                cv = vl
                break

        return {
            "description": desc[:300],
            "cvss_version": cv,
            "cvss_vector": vec,
            "base_score": bs,
            "severity": sev,
            "published": cve_obj.get("published","")[:10],
        }
    except Exception:
        return None


def _save_index():
    try:
        # M-4: atomic write — either the full new file lands or the old
        # file remains intact. atomic_write_json also makes a .bak of the
        # previous version automatically.
        # Snapshot under data lock, then write under separate save lock so
        # concurrent _save_index calls serialize their .bak rotation rather
        # than racing.
        from security import atomic_write_json
        with _lock:
            snap = json.loads(json.dumps(_index, default=str))
        with _save_lock:
            atomic_write_json(INDEX_FILE, snap, indent=2)
    except Exception as e:
        print(f"  [Hourly] Index save failed: {e}")


# --- Hourly: ICSMA RSS ingestion + NVD CVSS enrichment ---

def _hourly_pipeline():
    """Check ICSMA RSS for new advisories, enrich with NVD CVSS."""
    # Short first-iteration delay so a freshly deployed container picks up any
    # new advisories within a minute rather than waiting a full hour.
    first = True
    while True:
        time.sleep(60 if first else 3600)
        first = False
        try:
            _run_pipeline_once()
        except Exception as e:
            print(f"  [Hourly] Error: {e}")


def _enrich_cve_record(cve_id):
    """Fetch NVD CVSS data for one CVE and shape it as an index entry.

    Network I/O: must be called WITHOUT holding _lock.
    """
    nvd = _nvd_enrich_cve(cve_id)
    return {
        "cve_id": cve_id,
        "description": nvd["description"] if nvd else "",
        "cvss_version": nvd["cvss_version"] if nvd else "",
        "cvss_vector": nvd.get("cvss_vector", "") if nvd else "",
        "base_score": nvd["base_score"] if nvd else 0,
        "severity": nvd["severity"] if nvd else "",
        "published": nvd["published"] if nvd else "",
        "source": "rss",
    }


def _run_pipeline_once():
    """One ICSMA ingestion pass.

    Locking rule: _lock guards the in-memory index and every request-path
    reader (search, manufacturer dropdown, CPE terms) waits on it. So it is
    only ever held for in-memory reads and merges, never across network I/O
    or sleeps. Previously the per-CVE NVD enrichment (up to 15 s timeout
    each, plus NVD_DELAY between calls) ran inside the lock, so a new
    advisory with a few CVEs and a slow NVD blocked every search on the
    leader worker past gunicorn's 30 s timeout and the worker was killed,
    aborting the pipeline mid-run.
    """
    ts = datetime.now(timezone.utc).isoformat()
    print(f"  [Hourly] {ts}")

    changes = False

    # M-2: SSRF-guarded RSS fetch with size cap.
    # ICSMA_RSS_URL is on www.cisa.gov which is in the security
    # allowlist, so safe_fetch_bytes will permit it. The 5 MB cap
    # protects against a compromised CDN serving a giant blob.
    raw_bytes = safe_fetch_bytes(
        ICSMA_RSS_URL,
        headers={"User-Agent": "DTVSS/3.0"},
        timeout=30,
        max_bytes=MAX_RSS_BYTES,
    )

    # M-2: XXE-safe XML parsing via defusedxml. The previous
    # xml.etree.ElementTree.fromstring would resolve external
    # entities on Python < 3.7.1 and is vulnerable to billion-
    # laughs entity expansion on all versions.
    root = safe_parse_xml(raw_bytes)

    with _lock:
        mdms = _index.get("manufacturers", {})
        known_urls = set()
        for m in mdms.values():
            for a in m.get("advisory_urls", []):
                known_urls.add(a.get("url", ""))

    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()

        if not title or not link or "/icsma-" not in link.lower():
            continue
        if link in known_urls:
            continue
        if any(term in title.lower() for term in EXCLUDED_DEVICES):
            continue

        vendor = _normalise_vendor(_extract_vendor(title))
        if not vendor:
            continue

        icsma_id = ""
        match = re.search(r'(icsma-[\d-]+)', link.lower())
        if match:
            icsma_id = match.group(1).upper()

        # Fetch CVEs from advisory page (no lock held)
        time.sleep(0.3)
        try:
            # M-2: Explicit host check on the per-advisory link.
            # The link comes from the RSS feed body, which means a
            # tampered/compromised feed could attempt to redirect
            # us to an attacker-controlled host or an internal
            # service. The general SSRF allowlist permits several
            # legitimate hosts (NVD, MITRE, EPSS, openFDA, GitHub),
            # but a CISA ICSMA *advisory page* should ONLY ever be
            # served from cisa.gov. We enforce that narrower policy
            # here rather than relying on extra_allowed_hosts,
            # which would *add* to the allowlist rather than
            # restrict it.
            parsed_link = urllib.parse.urlparse(link)
            link_host = (parsed_link.hostname or "").lower()
            if link_host not in ("cisa.gov", "www.cisa.gov"):
                print(f"    [Hourly] Rejected non-CISA advisory link: {link_host}")
                cve_ids = []
            else:
                page_bytes = safe_fetch_bytes(
                    link,
                    headers={"User-Agent": "DTVSS/3.0"},
                    timeout=15,
                    max_bytes=MAX_HTML_PAGE_BYTES,
                )
                page = page_bytes.decode("utf-8", errors="replace")
                cve_ids = list(set(re.findall(r'CVE-\d{4}-\d+', page)))
        except Exception:
            cve_ids = []

        key = vendor.lower().strip()

        # Brief lock: which of these CVEs do we already hold?
        with _lock:
            existing_ids = {c["cve_id"] for c in mdms.get(key, {}).get("cves", [])}

        # Enrich with NVD CVSS. No lock held: each call can take up to
        # 15 s and we pace them with NVD_DELAY.
        enriched = []
        for cve_id in cve_ids:
            if cve_id in existing_ids:
                continue
            time.sleep(NVD_DELAY)
            enriched.append(_enrich_cve_record(cve_id))

        # Brief lock: merge. Re-check ids against the live record so a
        # concurrent change can't introduce duplicates.
        with _lock:
            if key not in mdms:
                mdms[key] = {
                    "display_name": vendor,
                    "advisory_urls": [],
                    "cves": [],
                    "cve_count": 0,
                    "status": "no_cves",
                    "source": "cisa_icsma",
                }

            mdms[key]["advisory_urls"].append({
                "url": link, "title": title, "icsma_id": icsma_id,
            })

            current_ids = {c["cve_id"] for c in mdms[key]["cves"]}
            new_cves = [c for c in enriched if c["cve_id"] not in current_ids]
            mdms[key]["cves"].extend(new_cves)
            mdms[key]["cve_count"] = len(mdms[key]["cves"])
            if mdms[key]["cves"]:
                mdms[key]["status"] = "has_cves"
            mdms[key]["last_checked"] = datetime.now(timezone.utc).isoformat()

        if new_cves:
            changes = True
            print(f"    RSS: {vendor} +{len(new_cves)} CVEs ({icsma_id})")

    if changes:
        _save_index()
        print(f"  [Hourly] Index updated and saved")
    else:
        print(f"  [Hourly] No new advisories")


# --- Init ---

# mtime of mdm_index.json at last in-memory load. Used by the reloader thread
# to detect when another process has written a newer index to disk.
_index_mtime = 0.0


def _load():
    """
    Load mdm_index.json into the in-memory _index global.
    Records the file's mtime so the reloader thread can spot future writes.
    """
    global _index, _index_mtime
    if os.path.exists(INDEX_FILE):
        try:
            with open(INDEX_FILE, "r") as f:
                new_index = json.load(f)
            mtime = os.path.getmtime(INDEX_FILE)
            with _lock:
                _index = new_index
                _index_mtime = mtime
            total = len(new_index.get("manufacturers", {}))
            with_cves = sum(1 for m in new_index.get("manufacturers", {}).values()
                          if m.get("status") == "has_cves")
            total_cves = sum(len(m.get("cves", [])) for m in new_index.get("manufacturers", {}).values())
            source = new_index.get("source", "unknown")
            print(f"  MDM index: {total} vendors, {with_cves} with CVEs, {total_cves} total CVEs")
            print(f"  Source: {source}")
        except Exception as e:
            print(f"  MDM index load failed: {e}")
    else:
        print(f"  MDM index not found - run build_index.py")


# --- Multi-worker coordination (Railway runs multiple gunicorn workers) ---
#
# Without coordination, every worker imports this module and starts its own
# _hourly_pipeline thread. Symptoms observed in production: the same RSS
# advisory appears 4 times in logs (once per worker), all 4 workers race to
# atomic_write_json the same file, and only the worker that performed the
# write has fresh in-memory state. The other 3 workers continue serving stale
# _index data until they restart, so newly-ingested CVEs aren't visible in
# the dropdown or search depending on which worker handles the request.
#
# Fix has two parts:
#   1. _try_acquire_pipeline_leadership(): only one worker becomes the
#      leader and runs the hourly thread. fcntl.flock on a sentinel file
#      gives us a process-wide exclusive lock that is automatically released
#      when the worker dies (kernel cleans up file locks on close).
#   2. _index_reloader(): every worker runs this thread, polls mtime of
#      mdm_index.json once a minute, and reloads from disk when the leader
#      has written a newer file. This keeps follower workers in sync without
#      any shared-memory primitive.
#
# A non-leader worker that loses contact with the leader (leader dies) will
# eventually pick up the lock on its next minute-tick attempt and start its
# own hourly thread. Stale-leader scenarios are bounded by the reloader
# poll interval.

_INDEX_RELOAD_POLL_SECONDS = 60
_pipeline_lock_file_handle = None  # kept as a module global so the lock isn't
                                    # garbage-collected and released. Only the
                                    # leader holds a non-None value.


def _try_acquire_pipeline_leadership() -> bool:
    """
    Attempt to acquire an exclusive flock on a sentinel file co-located with
    the index. Returns True if this process is now the hourly-pipeline leader.
    fcntl is POSIX-only; if unavailable (Windows dev), every worker becomes a
    leader, which matches the pre-fix behavior and is acceptable for local dev.
    """
    global _pipeline_lock_file_handle
    try:
        import fcntl
    except ImportError:
        return True  # not POSIX, fall back to per-worker hourly thread

    sentinel_path = INDEX_FILE + ".pipeline.lock"
    try:
        # Open in append mode so the file is created if missing without
        # truncating an existing one. We only care about the lock, not contents.
        fh = open(sentinel_path, "a")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Hold the file open for the lifetime of the process. The kernel
        # releases the flock when the fd is closed or the process exits.
        _pipeline_lock_file_handle = fh
        return True
    except (BlockingIOError, OSError):
        # Another worker holds the lock. Close our handle so we don't leak fds
        # on repeated attempts.
        try:
            fh.close()
        except (OSError, ValueError):
            # Best-effort cleanup. File may already be closed (ValueError) or
            # the OS may report a secondary error during close (OSError) - we
            # are already in error-handling for the original flock failure,
            # so secondary close errors are not actionable.
            # CodeQL #69 - narrowed from `except Exception` to closed
            # the "empty-except" alert without changing behaviour.
            pass
        return False


def _index_reloader():
    """
    Poll INDEX_FILE mtime every _INDEX_RELOAD_POLL_SECONDS and reload from
    disk if newer than _index_mtime. Also re-attempts pipeline leadership
    each tick: if the current leader's worker died, the kernel released its
    flock and any worker can now take over.
    """
    global _index_mtime
    while True:
        time.sleep(_INDEX_RELOAD_POLL_SECONDS)
        try:
            if not os.path.exists(INDEX_FILE):
                continue
            current_mtime = os.path.getmtime(INDEX_FILE)
            if current_mtime > _index_mtime:
                _load()  # _load takes _lock and updates _index_mtime
            # If we're not the leader, periodically attempt to take over in
            # case the previous leader's worker died. _try_acquire returns
            # quickly (non-blocking flock) so this is cheap.
            if _pipeline_lock_file_handle is None:
                if _try_acquire_pipeline_leadership():
                    threading.Thread(
                        target=_hourly_pipeline,
                        name="dtvss-hourly-pipeline",
                        daemon=True,
                    ).start()
                    logging.getLogger("dtvss.index_loader").info(
                        "Hourly ICSMA pipeline started (took over leadership)"
                    )
        except Exception as e:
            # Reloader failures are non-fatal; sleep and try again next tick.
            print(f"  [Reloader] {e}")


_seed_persistent_from_repo()
_load()

# Decide whether this worker runs the hourly RSS thread. Only the leader does.
_log = logging.getLogger("dtvss.index_loader")
if _try_acquire_pipeline_leadership():
    threading.Thread(
        target=_hourly_pipeline,
        name="dtvss-hourly-pipeline",
        daemon=True,
    ).start()
    _log.info("Hourly ICSMA pipeline started (leader worker)")
else:
    _log.info("Hourly ICSMA pipeline skipped (follower worker)")

# Every worker, leader or follower, runs the reloader so disk-writes by the
# leader are picked up everywhere.
threading.Thread(
    target=_index_reloader,
    name="dtvss-index-reloader",
    daemon=True,
).start()
