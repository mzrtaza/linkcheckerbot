"""
Checks the bot does by itself, without asking any outside service:
  - follow the link through every redirect
  - read the page (raw HTML only, nothing runs)
  - look at the address for tricks
  - look at the site's security certificate
  - see if the site shows phones and computers different pages (cloaking)

Nothing here opens the page in a real browser, so a dodgy link can't
infect the computer the bot runs on.
"""

import asyncio
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

MAX_REDIRECTS = 8
TIMEOUT = 10
MAX_PAGE_BYTES = 500_000

# Scam texts target phones, so we look like an iPhone by default.
PHONE_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
)
DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id",
    "lnkd.in", "qrco.de", "bl.ink", "short.gy", "urlz.fr",
}

# Popular platforms where ANYONE can make a page. A scam page on
# sites.google.com is still a scam, so popularity doesn't count here.
SHARED_HOSTS = {
    "sites.google.com", "docs.google.com", "forms.gle", "drive.google.com",
    "storage.googleapis.com", "firebaseapp.com", "web.app", "pages.dev",
    "workers.dev", "r2.dev", "vercel.app", "netlify.app", "github.io",
    "glitch.me", "weebly.com", "wixsite.com", "square.site", "blogspot.com",
    "webflow.io", "framer.app", "s3.amazonaws.com", "amazonaws.com",
    "azurewebsites.net", "web.core.windows.net", "ngrok.io", "ngrok-free.app",
    "replit.app", "godaddysites.com", "mystrikingly.com", "carrd.co",
    "notion.site", "linktr.ee", "typeform.com", "jotform.com",
}

# Brands scammers copy a lot in the UK, and their real domains.
BRANDS = {
    "royalmail": ["royalmail.com", "royalmail.co.uk"],
    "evri": ["evri.com"],
    "hermes": ["evri.com", "hermesworld.com", "hermes.com"],
    "parcelforce": ["parcelforce.com"],
    "dpd": ["dpd.co.uk", "dpd.com"],
    "yodel": ["yodel.co.uk"],
    "hmrc": ["gov.uk"],
    "dvla": ["gov.uk"],
    "govuk": ["gov.uk"],
    "nhs": ["nhs.uk"],
    "paypal": ["paypal.com", "paypal.me"],
    "amazon": ["amazon.co.uk", "amazon.com", "amzn.to", "amzn.eu", "amazonaws.com", "amazon.de", "amazon.fr", "amazon.it"],
    "apple": ["apple.com", "icloud.com"],
    "icloud": ["icloud.com", "apple.com"],
    "netflix": ["netflix.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com"],
    "outlook": ["outlook.com", "live.com", "microsoft.com"],
    "google": ["google.com", "google.co.uk", "googleapis.com", "googleusercontent.com", "gstatic.com", "goo.gl", "googleblog.com"],
    "barclays": ["barclays.co.uk", "barclays.com"],
    "lloyds": ["lloydsbank.com", "lloydsbank.co.uk"],
    "halifax": ["halifax.co.uk"],
    "natwest": ["natwest.com"],
    "santander": ["santander.co.uk"],
    "hsbc": ["hsbc.co.uk", "hsbc.com"],
    "nationwide": ["nationwide.co.uk"],
    "monzo": ["monzo.com"],
    "revolut": ["revolut.com"],
    "starling": ["starlingbank.com"],
    "whatsapp": ["whatsapp.com"],
    "instagram": ["instagram.com"],
    "facebook": ["facebook.com", "fb.com"],
    "tiktok": ["tiktok.com"],
    "ee": ["ee.co.uk"],
    "vodafone": ["vodafone.co.uk"],
    "o2": ["o2.co.uk"],
    "tfl": ["tfl.gov.uk"],
    "ticketmaster": ["ticketmaster.co.uk", "ticketmaster.com"],
}

# Domain endings that cost pennies and turn up far more in scam texts.
RISKY_TLDS = {
    "top", "xyz", "icu", "cfd", "sbs", "click", "buzz", "rest", "cyou", "live",
    "shop", "online", "site", "info", "support", "help", "zip", "mov", "lol",
    "vip", "win", "bond", "qpon", "monster", "beauty", "hair", "skin", "cam",
}

# Brand names that are also normal words or places (pineapple, Halifax town),
# so they only count as a whole word in the address.
WORDY_BRANDS = {"apple", "amazon", "outlook", "nationwide", "halifax", "santander",
                "hermes", "google", "starling", "yodel", "evri", "dpd", "nhs", "tfl"}

DANGEROUS_FILES = (".apk", ".exe", ".com", ".msi", ".scr", ".bat", ".dmg", ".pkg",
                   ".zip", ".rar", ".7z", ".iso", ".js", ".vbs", ".lnk")

URL_RE = re.compile(
    r"""(?ix)\b(
      (?:https?://|www\.)[^\s<>"']+
      |
      (?:[a-z0-9-]+\.)+[a-z]{2,24}/[^\s<>"']*
    )"""
)


# ---------------- small helpers ----------------

def find_links(text: str, hidden_urls: list[str] | None = None) -> list[str]:
    """Every link in a message, including ones hidden behind words."""
    found = list(hidden_urls or [])
    for m in URL_RE.finditer(text or ""):
        found.append(m.group(1).rstrip(".,!?)]}'\""))
    out = []
    for url in found:
        if not url.lower().startswith(("http://", "https://")):
            url = "https://" + url
        if url not in out:
            out.append(url)
    return out[:3]  # at most 3 links per message


def base_domain(host: str) -> str:
    """paypal.secure-login.co.uk -> secure-login.co.uk (good enough for us)."""
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "org", "gov", "ac", "net", "com", "ltd", "plc", "me"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def on_shared_host(host: str) -> str | None:
    host = host.lower()
    for h in SHARED_HOSTS:
        if host == h or host.endswith("." + h):
            return h
    return None


def is_brands_real_site(host: str, brand: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in BRANDS[brand])


def _edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _undo_lookalikes(s: str) -> str:
    """paypa1 -> paypal, arnazon -> amazon, g00gle -> google."""
    s = s.replace("rn", "m").replace("vv", "w")
    return s.translate(str.maketrans("0135@$", "oleaas"))


def _is_private_host(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return False  # doesn't exist / can't be looked up; the fetch will report it
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return True
    return False


# ---------------- 1. the address itself ----------------

# Invisible characters that flip text direction (so "fdp.exe" displays as
# "exe.pdf") or hide inside a word ("pay<invisible>pal").
DIRECTION_CHARS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f")
INVISIBLE_CHARS = set("\u200b\u200c\u200d\u2060\ufeff\u00ad")

# Query names sites use to pass you on to another address
REDIRECT_PARAMS = {"q", "url", "u", "redirect", "redirect_uri", "redirect_url", "next",
                   "target", "dest", "destination", "goto", "link", "continue", "return", "r"}


def hidden_links(url: str) -> list[str]:
    """Other addresses tucked inside this one, e.g. google.com/url?q=https://scam.top"""
    from urllib.parse import parse_qsl, unquote
    out = []
    for key, value in parse_qsl(urlparse(url).query, keep_blank_values=False):
        value = unquote(value)
        if key.lower() in REDIRECT_PARAMS and value.lower().startswith(("http://", "https://", "www.")):
            out.append(value if value.lower().startswith("http") else "https://" + value)
    return out


def address_flags(url: str) -> list[tuple[str, str]]:
    """Tricks in the link itself. Returns (strength, explanation) pairs.
    strength is 'strong', 'medium' or 'weak'."""
    flags = []

    if any(ch in DIRECTION_CHARS for ch in url):
        flags.append(("strong", "Contains a hidden character that reverses text, so the link "
                                "can look like it ends in something safe (like .pdf) when it doesn't."))
    if any(ch in INVISIBLE_CHARS for ch in url):
        flags.append(("strong", "Contains invisible characters hidden inside the address."))
    url = "".join(ch for ch in url if ch not in DIRECTION_CHARS and ch not in INVISIBLE_CHARS)

    raw_host = (urlparse(url).hostname or "")
    if any(ord(ch) > 127 for ch in raw_host):
        flags.append(("strong", "Uses look-alike foreign letters in the address (for example a "
                                "Russian 'а' instead of an English 'a')."))

    outer_site = base_domain(urlparse(url).hostname or "")
    for inner in hidden_links(url):
        if base_domain(urlparse(inner).hostname or "") == outer_site:
            continue  # google.com -> mail.google.com is fine
        flags.append(("medium", f"Passes you on to a different website: {urlparse(inner).hostname}"))
        for f in address_flags(inner):
            if f not in flags:
                flags.append(f)

    p = urlparse(url)
    host = (p.hostname or "").lower()
    words = [w for w in re.split(r"[.\-]", host) if w]
    squashed = host.replace("-", "").replace(".", "")
    shared = on_shared_host(host)

    try:
        ipaddress.ip_address(host)
        flags.append(("strong", "Uses a bare number (IP address) instead of a website name."))
    except ValueError:
        pass
    if "xn--" in host and not any("foreign letters" in f for _, f in flags):
        flags.append(("strong", "Uses look-alike foreign letters in the address."))
    if "@" in p.netloc:
        flags.append(("strong", "Has an @ in the address, an old trick to hide the real site."))
    if p.scheme == "http":
        flags.append(("weak", "Not encrypted (http, not https)."))
    if host.count(".") >= 4:
        flags.append(("weak", "Lots of dots in the address, often used to bury the real site name."))
    if base_domain(host) in SHORTENERS:
        flags.append(("weak", f"Shortened link ({host}), which hides where it goes."))
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in RISKY_TLDS:
        flags.append(("weak", f".{tld} addresses are cheap and common in scam texts."))
    if shared:
        flags.append(("weak", f"Hosted on {shared}, where anyone can make a page."))

    for brand in BRANDS:
        if is_brands_real_site(host, brand):
            continue
        if len(brand) <= 3:
            hit = brand in words  # "ee", "o2" only as whole words
        elif brand in WORDY_BRANDS:
            # whole word, or the start of one: "amazonprime" yes, "pineapple" no
            hit = any(_undo_lookalikes(w).startswith(brand) for w in words)
        else:
            hit = brand in squashed or brand in _undo_lookalikes(squashed)
        if hit:
            flags.append(("strong", f"Uses the name '{brand}' but isn't {brand}'s real website ({BRANDS[brand][0]})."))
            continue
        if len(brand) >= 5:
            for w in words:
                w2 = _undo_lookalikes(w)
                if w != brand and len(w) >= 4 and _edit_distance(w2, brand) == 1:
                    flags.append(("strong", f"'{w}' looks like a misspelling of '{brand}'."))
                    break
    return flags


# ---------------- 2. follow the link and read the page ----------------

class _PageReader(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title = ""
        self.text = []
        self.password_box = False
        self.card_box = False
        self.form_targets = []
        self.iframes = 0
        self.meta_refresh = None
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag in ("script", "style", "noscript", "svg"):
            self._skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag == "input":
            kind = a.get("type", "").lower()
            name = " ".join([a.get("name", ""), a.get("id", ""), a.get("autocomplete", ""),
                             a.get("placeholder", "")]).lower()
            if kind == "password":
                self.password_box = True
            if any(w in name for w in ("card", "cvv", "cvc", "cc-", "expiry", "sort code",
                                        "sortcode", "account number")):
                self.card_box = True
        elif tag == "form" and a.get("action"):
            self.form_targets.append(a["action"])
        elif tag == "iframe":
            self.iframes += 1
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh = a.get("content", "")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript", "svg") and self._skip:
            self._skip -= 1
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip and data.strip():
            self.text.append(data.strip())


async def _get(url: str, user_agent: str) -> dict:
    """Follow one link hop by hop and download the final page."""
    chain = [url]
    out = {"chain": chain, "error": None}
    async with httpx.AsyncClient(follow_redirects=False, timeout=TIMEOUT,
                                 headers={"User-Agent": user_agent,
                                          "Accept-Language": "en-GB,en;q=0.9"}) as client:
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            host = urlparse(current).hostname or ""
            if await asyncio.to_thread(_is_private_host, host):
                out["error"] = "Points at a private home-network address, so it wasn't opened."
                out["final_url"] = current
                return out
            try:
                async with client.stream("GET", current) as resp:
                    if resp.is_redirect and "location" in resp.headers:
                        current = urljoin(current, resp.headers["location"])
                        chain.append(current)
                        continue
                    body = b""
                    async for chunk in resp.aiter_bytes():
                        body += chunk
                        if len(body) > MAX_PAGE_BYTES:
                            break
                    out.update(final_url=current, status=resp.status_code,
                               content_type=resp.headers.get("content-type", "").lower(),
                               disposition=resp.headers.get("content-disposition", ""),
                               html=body.decode(resp.encoding or "utf-8", errors="replace"))
                    return out
            except httpx.HTTPError as e:
                out["error"] = f"Couldn't open it ({type(e).__name__})."
                out["final_url"] = current
                return out
        out["error"] = "Too many redirects."
        out["final_url"] = current
        return out


def _read_page(got: dict) -> dict:
    """Turn the raw download into facts about the page."""
    final = got.get("final_url", "")
    page = {"title": None, "text": "", "flags": [], "is_download": False}
    path = urlparse(final).path.lower()
    ctype = got.get("content_type", "")
    if (path.endswith(DANGEROUS_FILES) or "attachment" in got.get("disposition", "").lower()
            or any(t in ctype for t in ("application/vnd.android", "octet-stream", "x-msdownload"))):
        page["is_download"] = True
        page["flags"].append(("strong", "The link downloads a file or app instead of opening a page."))
        return page
    if got.get("status", 0) >= 400:
        page["flags"].append(("weak", f"The site answered with error {got['status']}."))
    if "html" not in ctype:
        return page

    html = got.get("html", "")
    r = _PageReader()
    try:
        r.feed(html)
    except Exception:
        pass
    final_host = urlparse(final).hostname or ""
    page["title"] = " ".join(r.title.split())[:200] or None
    page["text"] = " ".join(r.text)[:3000]

    if r.password_box:
        page["flags"].append(("medium", "The page asks for a password."))
    if r.card_box:
        page["flags"].append(("strong", "The page asks for card or bank details."))
    elsewhere = [t for t in r.form_targets
                 if urlparse(urljoin(final, t)).hostname not in (None, final_host)]
    if elsewhere:
        page["flags"].append(("strong", "Forms on the page send what you type to a different website."))
    if r.meta_refresh and "url=" in r.meta_refresh.lower():
        page["flags"].append(("weak", "The page automatically jumps to another address."))
    low = html.lower()
    if re.search(r"(window|document|top)\.location(\.href)?\s*=|location\.replace\(", low):
        page["flags"].append(("weak", "The page uses code to send you somewhere else."))
    if re.search(r"eval\(\s*(atob|unescape|function\(p,a,c,k)", low) or low.count("\\x") > 200:
        page["flags"].append(("medium", "The page has scrambled (obfuscated) code, often used to hide scam pages from scanners."))
    if r.iframes >= 3:
        page["flags"].append(("weak", "The page loads several hidden frames from elsewhere."))

    # Page calls itself Royal Mail / HMRC / etc but isn't on their site
    title_squashed = re.sub(r"[^a-z0-9]", "", (page["title"] or "").lower())
    for brand in BRANDS:
        if len(brand) >= 4 and brand in title_squashed and not is_brands_real_site(final_host, brand):
            page["flags"].append(("strong", f"The page calls itself '{brand}' but isn't on {brand}'s real website."))
            break
    return page


async def _safe_get(url: str, user_agent: str) -> dict:
    """_get, but any unexpected crash becomes "couldn't open it" instead of
    stopping every other check."""
    try:
        return await _get(url, user_agent)
    except Exception as e:
        return {"chain": [url], "final_url": url, "error": f"Couldn't open it ({type(e).__name__})."}


async def follow_and_read(url: str) -> dict:
    """Open the link as an iPhone, and again as a computer to spot cloaking."""
    phone, desktop = await asyncio.gather(_safe_get(url, PHONE_UA), _safe_get(url, DESKTOP_UA))
    page = _read_page(phone) if not phone["error"] else {"title": None, "text": "", "flags": [], "is_download": False}

    # Cloaking: scam sites often show phones the scam and computers something harmless.
    cloaking = False
    if not phone["error"] and not desktop["error"]:
        ph = urlparse(phone["final_url"]).hostname
        dh = urlparse(desktop["final_url"]).hostname
        if base_domain(ph or "") != base_domain(dh or ""):
            cloaking = True
        else:
            dt = _read_page(desktop).get("title")
            if page["title"] and dt and page["title"] != dt and not (set(page["title"].lower().split()) & set(dt.lower().split())):
                cloaking = True
    if cloaking:
        page["flags"].append(("strong", "It shows phones and computers different pages, a common trick to hide scams from checkers."))

    return {
        "chain": phone["chain"],
        "final_url": phone.get("final_url") or url,
        "error": phone["error"],
        "status": phone.get("status"),
        **page,
    }


# ---------------- 3. the security certificate ----------------

def _cert_info(host: str) -> dict | None:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "problem": e.verify_message or "invalid certificate"}
    except Exception:
        return None
    issued = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc)
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    return {
        "valid": True,
        "issued_days_ago": (datetime.now(timezone.utc) - issued).days,
        "issuer": issuer.get("organizationName", "unknown"),
    }


async def certificate(url: str) -> dict | None:
    p = urlparse(url)
    if p.scheme != "https" or not p.hostname:
        return None
    return await asyncio.to_thread(_cert_info, p.hostname)
