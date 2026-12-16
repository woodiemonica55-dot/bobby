"""Proxy pipeline: geo -> gate -> stripe, per proxy, as soon as it clears.

Supports http, https, socks4, socks4a, socks5 and socks5h, bare or with auth,
in URL form (scheme://user:pass@host:port) or colon form (host:port:user:pass).

SOCKS traffic goes through its own ProxyConnector and must NOT also get proxy=
(aiohttp would then treat the socks URL as an HTTP proxy and double-proxy it).
HTTP/HTTPS traffic uses proxy= and takes credentials from the URL.
"""
import asyncio, re
from urllib.parse import quote

import aiohttp

GATE_URL = "https://js.stripe.com/v3/"
STRIPE_HOST = "https://api.stripe.com"
PROXY_US_ONLY = False
STRIPE_REQUIRED = False          # True = Stripe stage gates the pool; False = advisory

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")

GATE_MARKERS = ("stripe", "pk_", "elements")
STRIPE_PROBES = (("/v1/charges", (401, 403)),)

GEO_PROBES = (
    ("https://ipwho.is/", "ip", "country_code"),
    ("https://ipapi.co/json/", "ip", "country_code"),
    ("https://ipinfo.io/json", "ip", "country"),
)

STAGE_CONCURRENCY = 150
TAIL_CONCURRENCY = 40
GEO_TIMEOUT = (5.0, 9.0)
GATE_TIMEOUT = (6.0, 12.0)
STRIPE_TIMEOUT = (6.0, 10.0)

SCHEMES = {"http", "https", "socks4", "socks4a", "socks5", "socks5h"}
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_HOST_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _timeout(pair):
    return aiohttp.ClientTimeout(total=pair[1], sock_connect=pair[0])


def _socks(url):
    return url.startswith(("socks4", "socks5"))


def _pk(url, socks):
    """SOCKS: proxy comes from the connector. HTTP/HTTPS: from the request."""
    return {} if socks else {"proxy": url}


def _norm(raw, default_type="http"):
    """Normalise any accepted proxy form to scheme://user:pass@host:port."""
    s = (raw or "").strip()
    if not s or s.startswith("#"):
        return None

    scheme = ""
    if "://" in s:
        scheme, s = s.split("://", 1)
        scheme = scheme.lower()

    user = pw = ""
    if "@" in s:
        cred, hostport = s.rsplit("@", 1)
        user, _, pw = cred.partition(":")
        host, _, port = hostport.rpartition(":")
    else:
        bits = s.split(":")
        if len(bits) >= 4:
            host, port, user, pw = bits[0], bits[1], bits[2], ":".join(bits[3:])
        elif len(bits) == 2:
            host, port = bits
        else:
            return None

    host, port = host.strip(), port.strip()
    if not host or not _HOST_RE.match(host) or not port.isdigit():
        return None
    if not (0 < int(port) < 65536):
        return None

    scheme = scheme or (default_type or "http").lower()
    if scheme not in SCHEMES:
        return None
    if scheme == "socks5h":                 # aiohttp_socks/Chromium want socks5 + rdns
        scheme = "socks5"

    auth = f"{quote(user, safe='')}:{quote(pw, safe='')}@" if user else ""
    return f"{scheme}://{auth}{host}:{int(port)}"


async def _geo(session, url, socks):
    for endpoint, ip_key, cc_key in GEO_PROBES:
        try:
            async with session.get(endpoint, timeout=_timeout(GEO_TIMEOUT),
                                   headers={"user-agent": UA,
                                            "accept": "application/json"},
                                   **_pk(url, socks)) as r:
                if r.status != 200:
                    continue
                data = await r.json(content_type=None)
        except Exception:
            continue
        ip = str(data.get(ip_key) or data.get("query") or "")
        cc = str(data.get(cc_key) or data.get("country") or "")
        if not _IP_RE.search(ip):
            continue
        if len(cc) == 2 and cc.isalpha():
            return ip, cc.upper()
    return "", "XX"


async def _gate(session, url, socks):
    try:
        async with session.get(GATE_URL, allow_redirects=True,
                               timeout=_timeout(GATE_TIMEOUT),
                               headers={"user-agent": UA, "accept": "*/*"},
                               **_pk(url, socks)) as r:
            if r.status >= 400:
                return False
            body = (await r.text()).lower()
    except Exception:
        return False
    return any(m in body for m in GATE_MARKERS)


async def _stripe(session, url, socks):
    for path, codes in STRIPE_PROBES:
        try:
            async with session.get(STRIPE_HOST + path, allow_redirects=False,
                                   timeout=_timeout(STRIPE_TIMEOUT),
                                   headers={"user-agent": UA,
                                            "accept": "application/json"},
                                   **_pk(url, socks)) as r:
                if r.status not in codes:
                    return False
        except Exception:
            return False
    return True


async def run(raw_lines, proxy_type="http", on_event=None):
    urls, seen, bad = [], set(), 0

    for raw in raw_lines:
        u = _norm(raw, proxy_type)
        if not u:
            if (raw or "").strip():
                bad += 1
            continue
        if u in seen:
            continue
        seen.add(u)
        urls.append(u)

    stats = {"submitted": len(urls), "malformed": bad, "live": 0,
             "us": 0, "gate": 0, "stripe": 0, "ready": 0, "dead": 0}

    def emit(label, state, **extra):
        if on_event:
            on_event({"label": label, "state": state, **extra})

    if not urls:
        return stats, []

    sem = asyncio.Semaphore(STAGE_CONCURRENCY)
    tail = asyncio.Semaphore(TAIL_CONCURRENCY)
    conn = aiohttp.TCPConnector(ssl=False, limit=STAGE_CONCURRENCY * 2,
                                force_close=True)
    ready = []

    async with aiohttp.ClientSession(timeout=_timeout(GATE_TIMEOUT),
                                     connector=conn) as shared:
        async def one(url):
            label = url.split("://", 1)[-1].split("@")[-1]
            socks = _socks(url)
            own, session = None, shared
            if socks:
                from aiohttp_socks import ProxyConnector
                own = ProxyConnector.from_url(url, ssl=False, rdns=True)
                session = aiohttp.ClientSession(timeout=_timeout(GATE_TIMEOUT),
                                                connector=own)
            try:
                emit(label, "pending")
                async with sem:
                    t0 = asyncio.get_running_loop().time()
                    ip, cc = await _geo(session, url, socks)
                    if not ip:
                        stats["dead"] += 1
                        emit(label, "dead")
                        return

                    if PROXY_US_ONLY and cc != "US":
                        emit(label, "filtered", cc=cc)
                        return

                    stats["live"] += 1
                    if cc == "US":
                        stats["us"] += 1
                    emit(label, "live", cc=cc)

                    async with tail:
                        if not await _gate(session, url, socks):
                            emit(label, "filtered", cc=cc, stage="gate")
                            return
                        stats["gate"] += 1
                        emit(label, "gate", cc=cc)

                        if await _stripe(session, url, socks):
                            stats["stripe"] += 1
                        elif STRIPE_REQUIRED:
                            emit(label, "filtered", cc=cc, stage="stripe")
                            return

                        ready.append(url)
                        stats["ready"] += 1
                        emit(label, "ready", cc=cc,
                             latency=round(asyncio.get_running_loop().time() - t0, 2))
            finally:
                if own is not None:
                    await session.close()
                    own.close()

        await asyncio.gather(*(one(u) for u in urls))

    await conn.close()
    return stats, ready