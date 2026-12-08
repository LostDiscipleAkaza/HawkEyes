"""
Stage 4: WHOIS / RDAP
Domain registration metadata. Domain age is one of the strongest single
signals for phishing: freshly-registered domains are disproportionately
malicious. Queries port-43 WHOIS quietly and falls back to HTTPS RDAP
(rdap.org) when port 43 is blocked, slow, or unsupported by a registry.
"""
from datetime import datetime, timezone
import logging

import requests
import whois as pywhois

RDAP_BOOTSTRAP_URL = "https://rdap.org/domain/"


def _first(value):
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _to_utc(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_iso_dt(value: str):
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return _to_utc(dt)
    except ValueError:
        return None


def _extract_vcard_fn(entity: dict):
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for prop in vcard[1]:
        if isinstance(prop, list) and len(prop) >= 4 and prop[0] in ("fn", "org"):
            val = prop[3]
            if isinstance(val, list):
                val = " ".join(str(x) for x in val if x)
            if val:
                return str(val).strip()
    return None


def _lookup_rdap(registered_domain: str, timeout: float = 5.0) -> dict:
    """Queries RDAP over HTTPS when legacy port-43 WHOIS fails or times out."""
    try:
        resp = requests.get(
            f"{RDAP_BOOTSTRAP_URL}{registered_domain}",
            headers={"Accept": "application/rdap+json, application/json"},
            timeout=timeout,
            allow_redirects=True,
        )
        if resp.status_code != 200:
            return {"error": f"RDAP returned HTTP {resp.status_code}"}

        data = resp.json()
        creation_dt = None
        expiration_str = None
        for ev in data.get("events", []):
            action = (ev.get("eventAction") or "").lower()
            if action == "registration" and not creation_dt:
                creation_dt = _parse_iso_dt(ev.get("eventDate"))
            elif action == "expiration" and not expiration_str:
                expiration_str = ev.get("eventDate")

        registrar = None
        org = None
        for ent in data.get("entities", []):
            roles = [r.lower() for r in (ent.get("roles") or [])]
            name = _extract_vcard_fn(ent)
            if "registrar" in roles and name and not registrar:
                registrar = name
            elif "registrant" in roles and name and not org:
                org = name

        nameservers = [
            ns.get("ldhName").lower()
            for ns in data.get("nameservers", [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ]

        age_days = (datetime.now(timezone.utc) - creation_dt).days if creation_dt else None
        return {
            "source": "rdap",
            "registrar": registrar,
            "creation_date": creation_dt.isoformat() if creation_dt else None,
            "expiration_date": str(expiration_str) if expiration_str else None,
            "age_days": age_days,
            "name_servers": nameservers or None,
            "org": org,
            "country": None,
        }
    except Exception as e:
        return {"error": str(e)}


def lookup_whois(registered_domain: str, timeout: float = 4.0) -> dict:
    if not registered_domain:
        return {"error": "no registered domain"}

    whois_err = None
    # Silence python-whois socket-timeout stderr noise across callers and --json runs
    logging.getLogger("whois.whois").setLevel(logging.CRITICAL)
    try:
        try:
            w = pywhois.whois(
                registered_domain,
                quiet=True,
                ignore_socket_errors=False,
                timeout=max(1, int(timeout)),
            )
        except TypeError:
            w = pywhois.whois(registered_domain)

        creation_date = _to_utc(_first(w.creation_date))
        expiration_date = _first(w.expiration_date)
        age_days = (datetime.now(timezone.utc) - creation_date).days if creation_date else None

        if creation_date or w.registrar:
            return {
                "source": "whois",
                "registrar": w.registrar,
                "creation_date": creation_date.isoformat() if creation_date else None,
                "expiration_date": str(expiration_date) if expiration_date else None,
                "age_days": age_days,
                "name_servers": w.name_servers,
                "org": w.org,
                "country": w.country,
            }
    except Exception as e:
        whois_err = str(e)

    # Port-43 WHOIS timed out, blocked, or empty -> fall back seamlessly to HTTPS RDAP
    rdap = _lookup_rdap(registered_domain, timeout=max(5.0, timeout))
    if not rdap.get("error"):
        return rdap

    return {"error": whois_err or rdap.get("error") or "WHOIS/RDAP lookup failed"}


if __name__ == "__main__":
    import json
    import sys

    domain = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    print(json.dumps(lookup_whois(domain), indent=2))
