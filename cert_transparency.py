"""
Stage 3.5: Certificate Transparency (CT)
Queries public Certificate Transparency (CT) logs (via crt.sh) to discover:
  - Historical certificate issuance patterns and longevity
  - Certificate churn / rapid re-issuance (a frequent indicator of phishing infrastructure)
  - Discovered subdomains and wildcard certificates
  - Certificate Authorities (CAs) used over time
  - First-seen vs most-recent issuance dates
"""
from datetime import datetime, timezone
import time
import requests

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

CRT_SH_API = "https://crt.sh/"
CERTSPOTTER_API = "https://api.certspotter.com/v1/issuances"

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
    ),
    "Accept": "application/json",
}

# In-memory cache to prevent crt.sh rate-limiting and timeouts on repeated lookups
_CT_CACHE = {}  # domain -> (timestamp, result_dict)
_CT_CACHE_TTL = 900  # 15 minutes


def _parse_iso(date_str: str):
    if not date_str:
        return None
    cleaned = date_str.strip().rstrip("Z").split(".")[0].split("+")[0]
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _clean_error(e: Exception) -> str:
    msg = str(e)
    if isinstance(e, requests.exceptions.ConnectionError):
        if "NameResolutionError" in msg or "Failed to resolve" in msg:
            return "Could not resolve Certificate Transparency log server (DNS/network unavailable)"
        if "RemoteDisconnected" in msg or "Connection aborted" in msg:
            return "CT log server closed connection without responding"
    if isinstance(e, requests.exceptions.Timeout):
        return "Certificate Transparency lookup timed out"
    return msg


def _summarize_ct_entries(entries: list, clean_domain: str, source: str = "crt.sh") -> dict:
    """Normalizes CT issuance records from crt.sh or CertSpotter into HawkEyes CT output."""
    flags = []
    risk_score = 0

    if not entries or not isinstance(entries, list):
        flags.append("No Certificate Transparency logs found for this domain")
        return {
            "source": source,
            "total_certs": 0,
            "first_seen": None,
            "last_seen": None,
            "history_days": None,
            "unique_issuers": [],
            "discovered_subdomains": [],
            "wildcard_count": 0,
            "recent_certs_7d": 0,
            "recent_certs_30d": 0,
            "flags": flags,
            "risk_score": 5,
            "error": None,
        }

    now = datetime.now(timezone.utc)
    earliest_dt = None
    latest_dt = None
    issuers = set()
    subdomains = set()
    wildcards = 0
    recent_7d = 0
    recent_30d = 0

    for entry in entries:
        if not isinstance(entry, dict):
            continue

        # Issuance timestamp (crt.sh: not_before / entry_timestamp; CertSpotter: not_before)
        dt = _parse_iso(entry.get("not_before")) or _parse_iso(entry.get("entry_timestamp"))
        if dt:
            if earliest_dt is None or dt < earliest_dt:
                earliest_dt = dt
            if latest_dt is None or dt > latest_dt:
                latest_dt = dt

            age_days = (now - dt).days
            if 0 <= age_days <= 7:
                recent_7d += 1
            if 0 <= age_days <= 30:
                recent_30d += 1

        # Issuer normalization across crt.sh string and CertSpotter dict
        raw_issuer = entry.get("issuer")
        if isinstance(raw_issuer, dict):
            friendly = raw_issuer.get("friendly_name")
            if friendly:
                issuers.add(friendly)
            else:
                issuer_name = raw_issuer.get("name", "")
                if "O=" in issuer_name:
                    issuers.add(issuer_name.split("O=")[1].split(",")[0].strip('"'))
                elif "CN=" in issuer_name:
                    issuers.add(issuer_name.split("CN=")[1].split(",")[0].strip('"'))
        else:
            issuer_name = entry.get("issuer_name", "")
            if "O=" in issuer_name:
                issuers.add(issuer_name.split("O=")[1].split(",")[0].strip('"'))
            elif "CN=" in issuer_name:
                issuers.add(issuer_name.split("CN=")[1].split(",")[0].strip('"'))

        # Subdomain discovery across crt.sh (name_value + common_name) and CertSpotter (dns_names)
        names = []
        if isinstance(entry.get("dns_names"), list):
            names.extend(str(n) for n in entry["dns_names"] if n)
        if entry.get("name_value"):
            names.extend(str(entry["name_value"]).split("\n"))
        if entry.get("common_name"):
            names.append(str(entry["common_name"]))

        for name in names:
            name = name.strip().lower()
            if not name:
                continue
            if name.startswith("*."):
                wildcards += 1
                name = name[2:]
            if name.endswith("." + clean_domain) or name == clean_domain:
                subdomains.add(name)

    history_days = (latest_dt - earliest_dt).days if (earliest_dt and latest_dt) else None

    if earliest_dt:
        total_age_from_first = (now - earliest_dt).days
        if total_age_from_first <= 7:
            flags.append(f"Brand-new certificate footprint: first logged in CT {total_age_from_first} day(s) ago")
            risk_score += 20
        elif total_age_from_first <= 30:
            flags.append(f"Recent certificate presence: first seen in CT logs {total_age_from_first} days ago")
            risk_score += 10

    if recent_7d >= 10:
        flags.append(f"High certificate churn: {recent_7d} certificates issued in the past 7 days")
        risk_score += 15

    return {
        "source": source,
        "total_certs": len(entries),
        "first_seen": earliest_dt.isoformat() if earliest_dt else None,
        "last_seen": latest_dt.isoformat() if latest_dt else None,
        "history_days": history_days,
        "unique_issuers": sorted(list(issuers)),
        "discovered_subdomains": sorted(list(subdomains))[:20],
        "wildcard_count": wildcards,
        "recent_certs_7d": recent_7d,
        "recent_certs_30d": recent_30d,
        "flags": flags,
        "risk_score": min(risk_score, 40),
        "error": None,
    }


def _query_certspotter(clean_domain: str, timeout: float = 6.0):
    """Queries SSLMate CertSpotter CT API as a fast fallback when crt.sh fails or rate-limits."""
    resp = requests.get(
        CERTSPOTTER_API,
        params={
            "domain": clean_domain,
            "include_subdomains": "true",
            "expand": ["dns_names", "issuer"],
        },
        headers=DEFAULT_HEADERS,
        timeout=timeout,
    )
    if resp.status_code != 200:
        return None, f"certspotter returned HTTP {resp.status_code}"
    return resp.json(), None


def check_certificate_transparency(domain: str, timeout: float = 7.0) -> dict:
    """
    Queries crt.sh (with automatic SSLMate CertSpotter fallback) for CT log
    records associated with the registered domain.
    """
    clean_domain = (domain or "").strip().lower()
    if clean_domain in _CT_CACHE:
        ts, cached = _CT_CACHE[clean_domain]
        if time.time() - ts < _CT_CACHE_TTL:
            return cached

    if not clean_domain or clean_domain in ("localhost", "127.0.0.1"):
        return {
            "total_certs": 0,
            "first_seen": None,
            "last_seen": None,
            "history_days": None,
            "unique_issuers": [],
            "discovered_subdomains": [],
            "wildcard_count": 0,
            "recent_certs_7d": 0,
            "recent_certs_30d": 0,
            "flags": [],
            "risk_score": 0,
            "error": "No valid domain to query",
        }

    crt_err = None
    try:
        resp = requests.get(
            CRT_SH_API,
            params={"q": f"%.{clean_domain}", "deduplicate": "Y", "output": "json"},
            headers=DEFAULT_HEADERS,
            timeout=timeout,
        )
        if resp.status_code == 200:
            try:
                entries = resp.json()
                res = _summarize_ct_entries(entries, clean_domain, source="crt.sh")
                if len(_CT_CACHE) > 500:
                    _CT_CACHE.clear()
                _CT_CACHE[clean_domain] = (time.time(), res)
                return res
            except ValueError:
                crt_err = "crt.sh returned malformed JSON"
        else:
            crt_err = f"crt.sh returned HTTP {resp.status_code}"
    except requests.RequestException as e:
        crt_err = f"CT log check failed: {_clean_error(e)}"

    # Primary (crt.sh) timed out, rate-limited (429), or failed (502/503) -> fallback to CertSpotter
    try:
        cs_entries, cs_err = _query_certspotter(clean_domain, timeout=timeout)
        if cs_err is None and cs_entries is not None:
            res = _summarize_ct_entries(cs_entries, clean_domain, source="certspotter")
            if len(_CT_CACHE) > 500:
                _CT_CACHE.clear()
            _CT_CACHE[clean_domain] = (time.time(), res)
            return res
    except requests.RequestException:
        pass

    return {
        "total_certs": 0,
        "first_seen": None,
        "last_seen": None,
        "history_days": None,
        "unique_issuers": [],
        "discovered_subdomains": [],
        "wildcard_count": 0,
        "recent_certs_7d": 0,
        "recent_certs_30d": 0,
        "flags": [],
        "risk_score": 0,
        "error": crt_err or "CT log lookup failed",
    }


if __name__ == "__main__":
    import json
    import sys

    test_domain = sys.argv[1] if len(sys.argv) > 1 else "github.com"
    print(json.dumps(check_certificate_transparency(test_domain), indent=2))

