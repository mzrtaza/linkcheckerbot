"""
Checks that ask outside services. Every one is free.

Blocklists (lists of sites already caught being bad):
  - Google Safe Browsing   (free key)   phishing + malware, used by Chrome and Safari
  - VirusTotal             (free key)   70+ antivirus and security companies at once
  - URLhaus by abuse.ch    (free key)   links that spread malware
  - Quad9 + Cloudflare     (no key)     security DNS services that block bad domains

Reputation (how trustworthy a site looks):
  - Domain age via RDAP    (no key)     the official registry: when was it registered?
  - First certificate seen (no key)     crt.sh: backup way to tell how new a site is
  - Tranco popularity      (no key)     is it one of the top 1 million websites?

Every function returns None if the service couldn't be reached or has no
key set, so one broken service never stops the bot.
"""

import base64
import logging
import os
from datetime import datetime, timezone

import httpx

TIMEOUT = 10
log = logging.getLogger("linkbot")


def _client(**kw):
    return httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True, **kw)


# ---------------- blocklists ----------------

# Google's v5 API replies in protobuf (a compact binary format), not JSON.
# The reply is: repeated ThreatUrl threats = 1; each ThreatUrl has
# string url = 1 and repeated ThreatType threat_types = 2.
GSB_TYPES = {1: "MALWARE", 2: "SOCIAL_ENGINEERING", 3: "UNWANTED_SOFTWARE",
             4: "POTENTIALLY_HARMFUL_APPLICATION"}


def _varint(buf: bytes, i: int) -> tuple[int, int]:
    n = shift = 0
    while True:
        b = buf[i]
        i += 1
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            return n, i
        shift += 7


def _fields(buf: bytes):
    """Yield (field_number, wire_type, value) from a protobuf message."""
    i = 0
    while i < len(buf):
        key, i = _varint(buf, i)
        field, wire = key >> 3, key & 7
        if wire == 0:
            val, i = _varint(buf, i)
        elif wire == 2:
            size, i = _varint(buf, i)
            val, i = buf[i:i + size], i + size
        elif wire == 1:
            val, i = buf[i:i + 8], i + 8
        elif wire == 5:
            val, i = buf[i:i + 4], i + 4
        else:
            raise ValueError("unknown wire type")
        yield field, wire, val


def parse_gsb_reply(buf: bytes) -> list[str]:
    found = set()
    for field, wire, val in _fields(buf):
        if field != 1 or wire != 2:
            continue  # field 2 is just the cache time
        for f2, w2, v2 in _fields(val):
            if f2 != 2:
                continue
            if w2 == 0:  # one type
                found.add(GSB_TYPES.get(v2, f"TYPE_{v2}"))
            elif w2 == 2:  # several types packed together
                j = 0
                while j < len(v2):
                    t, j = _varint(v2, j)
                    found.add(GSB_TYPES.get(t, f"TYPE_{t}"))
        if not found:
            found.add("UNSAFE")  # listed, type unknown: still a hit
    return sorted(found)


async def google_safe_browsing(urls: list[str]) -> list[str] | None:
    """Returns threat types found ([] = not listed). Free for non-commercial use."""
    key = os.getenv("GOOGLE_SAFE_BROWSING_KEY")
    if not key:
        return None
    params = [("key", key)] + [("urls", u) for u in urls[:50]]
    try:
        async with _client() as c:
            r = await c.get("https://safebrowsing.googleapis.com/v5/urls:search", params=params)
            if r.status_code != 200:
                # Google's error text never includes the key itself
                log.warning("Google Safe Browsing error %s: %s", r.status_code, r.text[:400])
                return None
            if "json" in r.headers.get("content-type", ""):
                found = set()
                for t in r.json().get("threats", []):
                    found.update(t.get("threatTypes", []))
                return sorted(found)
            return parse_gsb_reply(r.content)
    except Exception as e:
        log.warning("Google Safe Browsing failed: %s", type(e).__name__)
        return None


async def virustotal(url: str, domain: str) -> dict | None:
    """Looks up what VirusTotal's 70+ engines already know. We only LOOK UP,
    we never submit, so the link (which may contain personal info) isn't
    shared with VirusTotal's paying customers. Free key: 4 lookups a minute."""
    key = os.getenv("VIRUSTOTAL_KEY")
    if not key:
        return None
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        async with _client(headers={"x-apikey": key}) as c:
            r = await c.get(f"https://www.virustotal.com/api/v3/urls/{url_id}")
            scope = "link"
            if r.status_code == 404:  # never seen this exact link, try the website
                r = await c.get(f"https://www.virustotal.com/api/v3/domains/{domain}")
                scope = "website"
            if r.status_code == 404:
                return {"known": False}
            if r.status_code == 429:
                return None  # over the free limit, skip this time
            r.raise_for_status()
            stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
            return {
                "known": True,
                "scope": scope,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "engines": sum(stats.values()),
            }
    except Exception:
        return None


async def urlhaus(url: str, host: str) -> bool | None:
    """True if abuse.ch has this link or website listed for spreading malware."""
    key = os.getenv("URLHAUS_KEY")
    if not key:
        return None
    try:
        async with _client(headers={"Auth-Key": key}) as c:
            r1 = await c.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url})
            r2 = await c.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": host})
            return any(r.status_code == 200 and r.json().get("query_status") == "ok" for r in (r1, r2))
    except Exception:
        return None


async def _doh(server: str, name: str) -> dict | None:
    try:
        async with _client(headers={"accept": "application/dns-json"}) as c:
            r = await c.get(server, params={"name": name, "type": "A"})
            r.raise_for_status()
            return r.json()
    except Exception:
        return None


async def security_dns(host: str) -> list[str] | None:
    """Ask two security DNS services (used by millions of people to block
    bad sites) whether they block this domain. Compared against a normal
    lookup, so a site that's just down doesn't count as blocked."""
    normal = await _doh("https://cloudflare-dns.com/dns-query", host)
    if not normal or normal.get("Status") != 0 or not normal.get("Answer"):
        return None  # domain doesn't exist or lookup failed: can't tell
    blocked = []
    cf = await _doh("https://security.cloudflare-dns.com/dns-query", host)
    if cf and any(a.get("data") == "0.0.0.0" for a in cf.get("Answer", [])):
        blocked.append("Cloudflare")
    q9 = await _doh("https://dns.quad9.net:5053/dns-query", host)
    if q9 and q9.get("Status") == 3:  # "doesn't exist" = Quad9's way of blocking
        blocked.append("Quad9")
    return blocked


# ---------------- reputation ----------------

async def domain_age_days(domain: str) -> int | None:
    """Official registration date from RDAP (the modern WHOIS)."""
    try:
        async with _client() as c:
            r = await c.get(f"https://rdap.org/domain/{domain}")
            if r.status_code == 200:
                for e in r.json().get("events", []):
                    if e.get("eventAction") == "registration":
                        born = datetime.fromisoformat(e["eventDate"].replace("Z", "+00:00"))
                        return (datetime.now(timezone.utc) - born).days
    except Exception:
        pass
    return await _first_certificate_days(domain)


async def _first_certificate_days(domain: str) -> int | None:
    """Backup: every HTTPS certificate is logged publicly. The oldest one
    for a domain shows roughly when the site first went online."""
    try:
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.get("https://crt.sh/", params={"q": domain, "output": "json", "deduplicate": "Y"})
            certs = r.json()
            oldest = min(datetime.fromisoformat(x["not_before"]).replace(tzinfo=timezone.utc) for x in certs)
            return (datetime.now(timezone.utc) - oldest).days
    except Exception:
        return None


async def popularity_rank(domain: str) -> int | None:
    """Tranco top-1-million rank. 0 means not in the top million."""
    try:
        async with _client() as c:
            r = await c.get(f"https://tranco-list.eu/api/ranks/domain/{domain}")
            r.raise_for_status()
            ranks = r.json().get("ranks", [])
            if not ranks:
                return 0
            return sorted(ranks, key=lambda x: x["date"])[-1]["rank"]
    except Exception:
        return None
