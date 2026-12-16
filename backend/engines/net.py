"""Network layer: proxy parsing, pool, routes, per-card sessions.

AUTH is direct-only. CHARGE gates are proxy-only. Nothing in between.
"""
import asyncio, os, random, re, ssl, string, time

import aiohttp

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
ANY_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
CHALLENGE_RE = re.compile(
    r"just a moment|cf-browser|checking your browser|attention required|"
    r"enable javascript and cookies", re.I)

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
]

PROBE_URLS = ("https://api.ipify.org?format=json", "https://ifconfig.me/ip")
MAX_STRIKES = 3

try:
    from config import DIRECT_FALLBACK as _DIRECT_FALLBACK
except Exception:
    _DIRECT_FALLBACK = None

ALLOW_DIRECT = (os.getenv("HDMC_ALLOW_DIRECT_FALLBACK", "1") == "1"
                if _DIRECT_FALLBACK is None else bool(_DIRECT_FALLBACK))

DIRECT_CONCURRENCY = int(os.getenv("HDMC_DIRECT_CONCURRENCY", "10"))
PROXY_CONCURRENCY = int(os.getenv("HDMC_PROXY_CONCURRENCY", "40"))
DIRECT_JITTER = (0.10, 0.25)
DIRECT_RETRIES = int(os.getenv("HDMC_DIRECT_RETRIES", "3"))
RUNG_RETRIES = 2

MAX_ESCALATIONS = {"direct": 0, "required": 1}
TRANSIENT_STATUS = {403, 407, 429, 502, 503, 504}

GATE_POLICY = {"AUTH": "direct", "CHARGE_1": "required", "CHARGE_2": "required"}


def policy_for(gate):
    return GATE_POLICY.get(gate, "required")


class RouteError(Exception):
    pass


class RouteExhausted(Exception):
    pass


class NoRouteAvailable(Exception):
    pass


def parse_proxy(raw: str, default_scheme: str = "http"):
    raw = (raw or "").strip()
    if not raw or raw.startswith("#"):
        return None
    if "://" in raw:
        scheme, rest = raw.split("://", 1)
    else:
        scheme, rest = default_scheme, raw
    scheme = scheme.lower()
    if scheme == "socks5h":
        scheme = "socks5"
    if scheme not in ("http", "https", "socks4", "socks5"):
        scheme = default_scheme if default_scheme in ("http", "https", "socks4", "socks5") else "http"
    rest = rest.rstrip("/")

    creds = ""
    if "@" in rest:
        creds, rest = rest.rsplit("@", 1)
        creds += "@"
    elif rest.count(":") == 3:
        u, p, h, pt = rest.split(":")
        if pt.isdigit():
            creds, rest = f"{u}:{p}@", f"{h}:{pt}"

    if rest.startswith("["):
        host, _, port = rest.partition("]")
        host, port = host.lstrip("["), port.lstrip(":")
    else:
        host, _, port = rest.rpartition(":")

    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        return None
    return f"{scheme}://{creds}{host}:{port}"


class Route:
    __slots__ = ("proxy",)

    def __init__(self, proxy=None):
        self.proxy = proxy

    @property
    def is_direct(self):
        return self.proxy is None

    @property
    def is_socks(self):
        return not self.is_direct and self.proxy.url.startswith(("socks4", "socks5"))

    @property
    def label(self):
        return "direct" if self.is_direct else self.proxy.label

    @property
    def key(self):
        return "" if self.is_direct else self.proxy.url

    @property
    def url(self):
        return None if self.is_direct else self.proxy.url

    def __repr__(self):
        return f"<Route {self.label}>"


class Proxy:
    __slots__ = ("url", "label", "ip", "cc", "state", "latency", "score",
                 "strikes", "hosting")

    def __init__(self, url):
        self.url = url
        self.label = url.split("://", 1)[-1].split("@")[-1]
        self.ip = ""
        self.cc = ""
        self.state = "pending"
        self.latency = None
        self.score = 0.0
        self.strikes = 0
        self.hosting = False

    @property
    def dead(self):
        return self.state == "dead"

    @dead.setter
    def dead(self, value):
        if value:
            self.state = "dead"
        elif self.state == "dead":
            self.state = "pending"


class Transport:
    def __init__(self):
        self._direct = None
        self._proxied = None

    async def __aenter__(self):
        self._direct = aiohttp.TCPConnector(
            ssl=ssl.create_default_context(), limit=DIRECT_CONCURRENCY * 2,
            limit_per_host=DIRECT_CONCURRENCY, force_close=True)
        self._proxied = aiohttp.TCPConnector(
            ssl=False, limit=PROXY_CONCURRENCY * 2, force_close=True)
        return self

    async def __aexit__(self, *exc):
        for c in (self._direct, self._proxied):
            if c is not None:
                await c.close()

    def session(self, route, timeout):
        jar = aiohttp.CookieJar(unsafe=True)
        hdrs = {"user-agent": random.choice(USER_AGENTS)}
        if route.is_socks:
            from aiohttp_socks import ProxyConnector
            return aiohttp.ClientSession(
                connector=ProxyConnector.from_url(route.proxy.url, ssl=False),
                timeout=timeout, cookie_jar=jar, headers=hdrs)
        connector = self._direct if route.is_direct else self._proxied
        return aiohttp.ClientSession(
            connector=connector, connector_owner=False, timeout=timeout,
            cookie_jar=jar, headers=hdrs)


class CardSession:
    def __init__(self, transport, ladder, policy, max_escalations=None):
        self.transport = transport
        self.ladder = ladder
        self.max_escalations = (max_escalations if max_escalations is not None
                                else MAX_ESCALATIONS.get(policy, 1))
        self.retries = (DIRECT_RETRIES if ladder[0].is_direct else RUNG_RETRIES)
        self.rung_tries = 0
        self.i = 0
        self.escalations = 0
        self.route = None
        self.used_direct = False
        self._session = None

    async def __aenter__(self):
        await self._bind(self.ladder[0])
        return self

    async def __aexit__(self, *exc):
        if self._session is not None:
            await self._session.close()

    async def _bind(self, route):
        if self._session is not None:
            await self._session.close()
        self.route = route
        self.used_direct = route.is_direct
        self._session = self.transport.session(
            route, aiohttp.ClientTimeout(total=30.0, sock_connect=8.0))

    async def _escalate(self):
        self.i += 1
        await self._bind(self.ladder[self.i])
        self.rung_tries = 0

    async def _retry_or_raise(self, reason):
        if self.i + 1 < len(self.ladder) and self.escalations < self.max_escalations:
            self.escalations += 1
            await self._escalate()
            return
        if self.rung_tries < self.retries:
            self.rung_tries += 1
            await asyncio.sleep(0.4 * self.rung_tries + random.random() * 0.3)
            return
        raise RouteError(reason)

    async def request(self, method, url, *, read_body=True, **kw):
        while True:
            proxy = None if self.route.is_socks else self.route.url
            kw.setdefault("allow_redirects", True)
            try:
                async with self._session.request(method, url, proxy=proxy, **kw) as r:
                    body = await r.text() if read_body else ""
                    status = r.status
                    headers = dict(r.headers)
                    final_url = str(r.url)
            except (aiohttp.ClientError, asyncio.TimeoutError, ssl.SSLError, OSError) as e:
                await self._retry_or_raise(f"{type(e).__name__}: {e}"[:120])
                continue

            if self.is_transient(status, body):
                await self._retry_or_raise(f"http {status}")
                continue

            return Response(status, body, headers, final_url, self.route)

    @staticmethod
    def is_transient(status, body):
        if status in TRANSIENT_STATUS:
            return True
        if status == 200 and body and CHALLENGE_RE.search(body[:4000]):
            return True
        return False


class Response:
    __slots__ = ("status", "text", "headers", "url", "route")

    def __init__(self, status, text, headers, url, route):
        self.status = status
        self.text = text
        self.headers = headers
        self.url = url
        self.route = route

    @property
    def ok(self):
        return 200 <= self.status < 400

    @property
    def via(self):
        return self.route.label

    def json(self):
        import json as _j
        return _j.loads(self.text)


class ProxyPool:
    def __init__(self, raw_lines, default_scheme="http"):
        self.items, seen, self.malformed = [], set(), 0
        for raw in raw_lines:
            url = parse_proxy(raw, default_scheme)
            if not url:
                if (raw or "").strip():
                    self.malformed += 1
                continue
            if url in seen:
                continue
            seen.add(url)
            self.items.append(Proxy(url))
        self.free = list(self.items)
        self.lock = asyncio.Lock()
        self._rr = 0

    def __len__(self):
        return len(self.items)

    def ready(self):
        return sorted((p for p in self.items if p.state == "ready"),
                      key=lambda p: p.score, reverse=True)

    def ready_count(self):
        return sum(1 for p in self.items if p.state == "ready")

    def live_count(self):
        return sum(1 for p in self.items if not p.dead)

    def raw_live(self):
        return [p.label for p in self.items if not p.dead]

    def assume_ready(self):
        for p in self.items:
            if not p.dead:
                p.state = "ready"
                p.score = 50.0

    def stats(self):
        return {"submitted": len(self.items), "malformed": self.malformed,
                "live": self.live_count(), "ready": self.ready_count(),
                "dead": sum(1 for p in self.items if p.dead)}

    async def probe(self, timeout=8.0, workers=150):
        import aiohttp as _a
        if not self.items:
            return 0
        sem = asyncio.Semaphore(workers)
        conn = _a.TCPConnector(ssl=False, limit=workers * 2, force_close=True)
        to = _a.ClientTimeout(total=timeout, sock_connect=5.0)
        live = 0

        async with _a.ClientSession(timeout=to, connector=conn) as shared:
            async def one(p):
                nonlocal live
                async with sem:
                    p.state, p.strikes = "pending", 0
                    socks = p.url.startswith(("socks4", "socks5"))
                    sess, own = shared, None
                    if socks:
                        from aiohttp_socks import ProxyConnector
                        own = ProxyConnector.from_url(p.url, ssl=False)
                        sess = _a.ClientSession(timeout=to, connector=own)
                    try:
                        for u in PROBE_URLS:
                            try:
                                async with sess.get(
                                    u, proxy=None if socks else p.url,
                                    headers={"user-agent": random.choice(USER_AGENTS)},
                                ) as r:
                                    body = (await r.text()).strip()
                                    m = ANY_IP_RE.search(body)
                                    if r.status == 200 and m:
                                        p.ip = m.group(0)
                                        p.state = "ready"
                                        live += 1
                                        return
                            except Exception:
                                pass
                        p.state = "dead"
                        if p in self.free:
                            self.free.remove(p)
                    finally:
                        if own is not None:
                            await sess.close()

            await asyncio.gather(*(one(p) for p in self.items))
        await conn.close()
        return live

    def ladder(self, policy="direct"):
        if policy == "required":
            ready = self.ready()
            if not ready:
                raise NoRouteAvailable("gate requires proxies; none are ready")
            return [Route(p) for p in ready]
        return [Route(None)]

    def direct_jitter(self):
        return random.uniform(*DIRECT_JITTER)

    async def bury(self, p):
        if p is None or p.dead:
            return
        async with self.lock:
            p.dead = True
            if p in self.free:
                self.free.remove(p)

    async def report_fail(self, p):
        if p is None:
            return
        p.strikes += 1
        if p.strikes >= MAX_STRIKES:
            await self.bury(p)

    def next(self):
        live = [p for p in self.items if not p.dead]
        if not live:
            return None
        self._rr += 1
        return live[self._rr % len(live)]

    async def lease(self, exclude=(), timeout=90.0):
        deadline = time.monotonic() + timeout
        while True:
            async with self.lock:
                cands = [p for p in self.free if not p.dead and p.url not in exclude]
                if cands:
                    p = random.choice(cands)
                    self.free.remove(p)
                    return p
            if time.monotonic() >= deadline:
                return None
            await asyncio.sleep(0.2)

    async def release(self, p):
        if p is None or p.dead:
            return
        async with self.lock:
            if p not in self.free:
                self.free.append(p)


def generate_email():
    u = "".join(random.choices(string.ascii_lowercase, k=random.randint(9, 13)))
    return f"{u}{random.randint(100, 9999)}@{random.choice(['gmail.com', 'outlook.com', 'yahoo.com', 'proton.me'])}"


def parse_card(raw: str):
    parts = (raw or "").strip().replace(" ", "").split("|")
    if len(parts) < 4:
        return None
    num, mm, yy, cvc = parts[0], parts[1], parts[2], parts[3].strip()
    if "/" in mm:
        mm, _, yy = mm.partition("/")
    if not (num.isdigit() and 12 <= len(num) <= 19):
        return None
    if not (mm.isdigit() and cvc.isdigit()):
        return None
    mm = mm.zfill(2)
    if not 1 <= int(mm) <= 12:
        return None
    yy = yy[-2:] if len(yy) == 4 else yy.zfill(2)
    if not (yy.isdigit() and len(yy) == 2):
        return None
    return {"number": num, "mm": mm, "yy": yy, "cvc": cvc}


def normalize_site(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return ""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    url = url.rstrip("/")
    if "/my-account" not in url.lower():
        url += "/my-account"
    return url.rstrip("/") + "/"