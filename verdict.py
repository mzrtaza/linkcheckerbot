"""
Runs every check on one link and decides the danger level.

The level is decided HERE, by fixed rules, not by the AI. The AI can only
make a verdict MORE cautious, never less. Three levels, and none of them
is "safe", because no checker can promise that:

    scam      🚫 Likely scam
    careful   ⚠️ Be careful
    clear     🟢 No warning signs found (not a promise it's safe)
"""

import asyncio
from urllib.parse import urlparse

import checks
import lookups

LEVELS = ["clear", "careful", "scam"]


def higher(a: str, b: str) -> str:
    return a if LEVELS.index(a) >= LEVELS.index(b) else b


async def scan(url: str) -> dict:
    page = await checks.follow_and_read(url)
    final = page["final_url"]
    host = (urlparse(final).hostname or "").lower()
    domain = checks.base_domain(host) if host else ""
    every_url = list(dict.fromkeys(page["chain"] + [final]))

    # run all the outside checks at the same time
    gsb, vt, haus, dns_block, age, rank, cert = await asyncio.gather(
        lookups.google_safe_browsing(every_url),
        lookups.virustotal(final, domain),
        lookups.urlhaus(final, host),
        lookups.security_dns(host),
        lookups.domain_age_days(domain),
        lookups.popularity_rank(domain),
        checks.certificate(final),
    )

    flags = []  # (strength, explanation)
    for u in every_url:
        for f in checks.address_flags(u):
            if f not in flags:
                flags.append(f)
    flags += page["flags"]

    # ---- blocklists: any hit means scam, no arguing ----
    blocklist_hits = []
    if gsb:
        blocklist_hits.append(f"Google Safe Browsing lists it ({', '.join(t.lower().replace('_', ' ') for t in gsb)}).")
    if vt and vt.get("known") and vt["malicious"] >= 2:
        blocklist_hits.append(f"{vt['malicious']} of {vt['engines']} security companies on VirusTotal flag this {vt['scope']} as malicious.")
    if haus:
        blocklist_hits.append("abuse.ch URLhaus lists it for spreading malware.")
    if dns_block:
        blocklist_hits.append(f"Blocked by {' and '.join(dns_block)} security DNS as a known bad site.")

    if vt and vt.get("known") and (vt["malicious"] == 1 or vt["suspicious"] >= 2):
        flags.append(("medium", f"VirusTotal: {vt['malicious']} flag it malicious and {vt['suspicious']} suspicious."))

    # ---- reputation ----
    shared = checks.on_shared_host(host)
    popular = bool(rank) and rank <= 100_000 and not shared
    if age is not None and age < 30:
        flags.append(("strong", f"The website is only {age} days old. Scam sites usually are."))
    elif age is not None and age < 180:
        flags.append(("medium", f"The website is fairly new ({age} days old)."))
    if rank == 0 and not shared:
        flags.append(("weak", "Not one of the top 1 million websites."))
    if cert and not cert["valid"]:
        flags.append(("strong", f"Its security certificate is invalid ({cert['problem']})."))
    if page["error"]:
        flags.append(("medium", page["error"]))

    # Google and VirusTotal are the big blocklists. Without at least one of
    # them, a clean result isn't trustworthy, so never call it clear.
    if gsb is None and vt is None:
        flags.append(("medium", "Couldn't check Google's or VirusTotal's lists of known bad sites, so this was only a partial check."))

    # ---- rules ----
    strong = [f for s, f in flags if s == "strong"]
    medium = [f for s, f in flags if s == "medium"]
    weak = [f for s, f in flags if s == "weak"]
    asks_secrets = any("password" in f or "card or bank" in f for f in strong + medium)
    pretends_brand = any("isn't" in f or "misspelling" in f or "calls itself" in f for f in strong)
    brand_new = age is not None and age < 30

    if blocklist_hits:
        level = "scam"
    elif pretends_brand and (asks_secrets or brand_new):
        level = "scam"
    elif len(strong) >= 2 and (asks_secrets or brand_new):
        level = "scam"
    elif strong or medium or (len(weak) >= 2 and not popular):
        level = "careful"
    else:
        level = "clear"

    return {
        "link_sent": url,
        "ends_up_at": final,
        "redirect_chain": page["chain"],
        "level": level,
        "blocklist_hits": blocklist_hits,
        "red_flags": strong + medium + weak,
        "domain_age_days": age,
        "popularity_rank": rank if rank else ("not in top 1 million" if rank == 0 else "unknown"),
        "certificate": cert,
        "page_title": page["title"],
        "page_text": page["text"],
        "is_download": page["is_download"],
        "checks_run": {
            "Google": "listed" if gsb else ("clear" if gsb == [] else None),
            "VirusTotal": (f"{vt['malicious']}/{vt['engines']}" if vt and vt.get("known")
                           else ("never seen" if vt else None)),
            "URLhaus": "listed" if haus else ("clear" if haus is False else None),
            "Security DNS": ("blocked" if dns_block else "clear") if dns_block is not None else None,
        },
        "google_flagged": bool(gsb),
    }
