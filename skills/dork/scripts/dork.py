#!/usr/bin/env python3
"""Multi-engine dork search, no API keys. Plain HTTP first, Camoufox on block.

usage: dork.py 'site:example.com inurl:admin' -n 100 [--engines ddg,bing,brave,yahoo,mojeek,google]
               [--json] [--browser auto|always|never] [--max-pages 15] [--headful]
"""
import argparse, base64, json, random, re, sys, time
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

import requests
from bs4 import BeautifulSoup

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
BLOCK = re.compile(r"captcha|unusual traffic|are you a human|verify you are|are you a robot|not a robot|anomaly|/sorry/|challenge-form|consent\.google|please enable javascript", re.I)

CONSENT = re.compile(r"accept all|zaakceptuj wszystkie|agree|alle akzeptieren|tout accepter|aceptar todo|i accept|accept cookies|consent", re.I)


def log(*a):
    print(*a, file=sys.stderr)


# ---- result URL unwrapping -------------------------------------------------
def unwrap(href):
    if not href:
        return None
    if href.startswith("//"):
        href = "https:" + href
    u = urlparse(href)
    q = parse_qs(u.query)
    if "duckduckgo.com" in u.netloc and "uddg" in q:
        return q["uddg"][0]
    if u.netloc.endswith("bing.com") and u.path.startswith("/ck/") and "u" in q:
        v = q["u"][0]
        if v.startswith("a1"):
            v = v[2:]
            try:
                return base64.urlsafe_b64decode(v + "=" * (-len(v) % 4)).decode()
            except Exception:
                return None
    if "r.search.yahoo.com" in u.netloc:
        m = re.search(r"/RU=([^/]+)/R[KS]=", href)
        return unquote(m.group(1)) if m else None
    if u.path == "/url" and "google." in u.netloc:
        return (q.get("q") or q.get("url") or [None])[0]
    return href if u.scheme in ("http", "https") else None


def pick(soup, sel, skip_hosts=()):
    out = []
    for a in soup.select(sel):
        url = unwrap(a.get("href"))
        if url and not any(h in urlparse(url).netloc for h in skip_hosts):
            out.append((url, a.get_text(" ", strip=True)))
    return out


# ---- pagination helpers ----------------------------------------------------
def _next_form(prev, base="https://html.duckduckgo.com/html/"):
    if prev is None:
        return None
    forms = prev.select("div.nav-link form")
    form = forms[-1] if forms else None
    if not form:
        return None
    data = {x["name"]: x.get("value", "") for x in form.select("input[name]")}
    return base + "?" + urlencode(data)


def _dedup_pick(soup, sel, skip_hosts=()):
    """pick() but dedup by URL (some engines repeat thumbnail links)."""
    seen_urls = set()
    out = []
    for u, t in pick(soup, sel, skip_hosts):
        key = u.split("#")[0].rstrip("/")
        if key not in seen_urls:
            seen_urls.add(key)
            out.append((u, t))
    return out


# ---- engines ----------------------------------------------------------------
ENGINES = {
    # DuckDuckGo lite — minimal HTML, works without JS
    "ddg": dict(
        build=lambda q, i, p: f"https://lite.duckduckgo.com/lite/?q={quote(q)}&s={i * 10}" if i < 5 else _next_form(p, "https://lite.duckduckgo.com/lite/"),
        parse=lambda s: [(unwrap(a.get("href")), a.get_text(" ", strip=True)) for a in s.select("a.result-link") if unwrap(a.get("href"))],
        waiter="a.result-link",
        force_browser=False,
    ),
    "bing": dict(
        # URL used only for parse; actual nav is done by bing_browse_fn via form submit
        build=lambda q, i, p: f"https://www.bing.com/search?q={quote(q)}&count=50&cc=us&mkt=en-US&setlang=en&SafeSearch=Off&first={i * 50 + 1}",
        parse=lambda s: list(dict.fromkeys([(a["href"], a.get_text(" ", strip=True)) for a in s.select("li.b_algo a[href^=https]")
                             if not any(h in a["href"] for h in ("bing.com", "microsoft.com", "go.microsoft"))])),
        waiter="li.b_algo",
        force_browser=True,
    ),
    "brave": dict(
        build=lambda q, i, p: f"https://search.brave.com/search?q={quote(q)}&source=web&offset={i * 10}",
        parse=lambda s: _dedup_pick(s, "a.l1[href^=http]", ("brave.com", "bravesoftware.com")),
        waiter="a.l1",
        force_browser=True,  # Brave is a SPA
    ),
    "yahoo": dict(
        build=lambda q, i, p: f"https://search.yahoo.com/search?p={quote(q)}&n=30&b={i * 30 + 1}",
        parse=lambda s: [x for x in pick(s, "div.algo a[href]", ("yahoo.com", "bing.com")) if x[1]],
        waiter="div.algo, #web",
        force_browser=False,
    ),
    # Ecosia: Bing-powered index, different from main Bing results, works without IP issues
    "ecosia": dict(
        build=lambda q, i, p: f"https://www.ecosia.org/search?q={quote(q)}&p={i}",
        parse=lambda s: _dedup_pick(s, ".result__link[href^=http]", ("ecosia.org",)),
        waiter=".result__link",
        force_browser=True,
    ),
    # Startpage: proxies Google, works where direct Google is blocked
    "startpage": dict(
        build=lambda q, i, p: f"https://www.startpage.com/search?q={quote(q)}&lang=en&page={i + 1}",
        parse=lambda s: _dedup_pick(s, "a.result-link[href^=http]", ("startpage.com",)),
        waiter="a.result-link",
        force_browser=True,
    ),
}
DEFAULT_ORDER = ["ddg", "bing", "brave", "yahoo", "ecosia", "startpage"]

SORRY_PATTERN = re.compile(r"/sorry/|automated queries|unusual traffic|verify you.re human|captcha|This page appears when Google", re.I)


# ---- fetchers ----------------------------------------------------------------
class Fetcher:
    def __init__(self, mode, headful):
        self.mode, self.headful = mode, headful
        self.http = requests.Session()
        self.http.headers.update({
            "User-Agent": UA,
            "Accept-Language": "en-US,en;q=0.9",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        })
        self._cm = self._browser = self._page = None

    def via_http(self, url):
        try:
            r = self.http.get(url, timeout=20)
        except requests.RequestException as e:
            log(f"  http error: {e}")
            return None
        if r.status_code in (403, 429, 503) or BLOCK.search(r.text[:20000]):
            return None
        return r.text

    def _ensure_browser(self):
        if self._page is None:
            from camoufox.sync_api import Camoufox
            self._cm = Camoufox(headless=not self.headful, humanize=True, geoip=False)
            self._browser = self._cm.__enter__()
            self._page = self._browser.new_page()
            self._page.set_viewport_size({"width": 1440, "height": 900})

    def _bing_form_search(self, query, first):
        """Navigate to Bing via homepage form to avoid direct-URL bot detection."""
        page = self._page
        cur = page.url
        if "bing.com" not in cur:
            try:
                page.goto("https://www.bing.com/", wait_until="domcontentloaded", timeout=20000)
                page.wait_for_timeout(1500)
            except Exception:
                pass
        try:
            page.fill("textarea[name=q], input[name=q]", query, timeout=5000)
            page.keyboard.press("Enter")
            try:
                page.wait_for_selector("li.b_algo", timeout=12000)
            except Exception:
                page.wait_for_timeout(3000)
            # pagination: Bing form only covers page 1; subsequent pages use URL
            if first != 1:
                purl = f"https://www.bing.com/search?q={quote(query)}&count=50&cc=us&mkt=en-US&setlang=en&SafeSearch=Off&first={first}"
                page.goto(purl, wait_until="domcontentloaded", timeout=30000)
                try:
                    page.wait_for_selector("li.b_algo", timeout=10000)
                except Exception:
                    pass
            page.wait_for_timeout(1200)
            return page.content()
        except Exception as e:
            log(f"  bing form error: {e}")
            return None

    def via_browser(self, url, waiter=None):
        self._ensure_browser()
        # Bing: use form-submit to avoid direct-URL bot detection
        if "bing.com/search" in url:
            u = urlparse(url)
            q = parse_qs(u.query)
            query = q.get("q", [""])[0]
            first = int(q.get("first", [1])[0])
            html = self._bing_form_search(query, first)
            if html is None:
                return None
            if SORRY_PATTERN.search(html[:30000]):
                log(f"  bing blocked (sorry/captcha)")
                return None
            return html
        try:
            try:
                self._page.goto(url, wait_until="domcontentloaded", timeout=60000)
            except Exception:
                # timeout on domcontentloaded — page may still be usable
                pass
            # wait for real content or redirect to settle
            if waiter:
                try:
                    self._page.wait_for_selector(waiter, timeout=15000)
                except Exception:
                    self._page.wait_for_timeout(3000)
            else:
                self._page.wait_for_timeout(2500)
            # click cookie/consent banners
            for btn_text in ["Accept all", "Accept All", "Agree", "I Accept", "Zaakceptuj wszystkie",
                             "Alle akzeptieren", "Tout accepter", "Aceptar todo", "Accept cookies",
                             "OK", "Got it"]:
                try:
                    self._page.get_by_role("button", name=re.compile(re.escape(btn_text), re.I)).first.click(timeout=1500)
                    self._page.wait_for_timeout(1000)
                    break
                except Exception:
                    pass
            # brief humanizing pause
            self._page.wait_for_timeout(random.randint(600, 1400))
            html = self._page.content()
            cur_url = self._page.url
            # detect sorry/captcha pages that require human interaction
            if SORRY_PATTERN.search(html[:30000]) or "/sorry/" in cur_url or "accounts.google.com" in cur_url:
                log(f"  browser blocked (sorry/captcha at {cur_url[:60]})")
                return None
            return html
        except Exception as e:
            log(f"  browser error: {e}")
            return None

    def get(self, url, force_browser=False, waiter=None):
        if self.mode != "always" and not force_browser:
            html = self.via_http(url)
            if html is not None:
                return html, "http"
            if self.mode == "never":
                return None, "blocked"
            log("  blocked -> camoufox")
        elif self.mode == "never":
            return None, "blocked"
        return self.via_browser(url, waiter=waiter), "camoufox"

    def close(self):
        if self._cm:
            try:
                self._cm.__exit__(None, None, None)
            except Exception:
                pass


# ---- dork-aware post filter -------------------------------------------------
def make_filter(query):
    sites = [(m.group(1) == "-", m.group(2).strip('"').lower()) for m in re.finditer(r'(-?)site:(\S+)', query)]
    inurl = [(m.group(1) == "-", (m.group(2) or m.group(3)).lower())
             for m in re.finditer(r'(-?)inurl:(?:"([^"]+)"|(\S+))', query)]

    def ok(url):
        host, low = (urlparse(url).hostname or "").lower(), url.lower()
        for neg, d in sites:
            hit = host == d or host.endswith("." + d)
            if hit == neg:
                return False
        for neg, s in inurl:
            if (s in low) == neg:
                return False
        return True

    return ok


def relax(query):
    """Operators -> bare keywords so engines that reject dorks still return something; post-filter keeps it exact."""
    q = re.sub(r'(^|\s)-\w+:(?:"[^"]*"|\S+)', " ", query)
    q = re.sub(r'\b(?:site|inurl|intitle|intext|filetype|ext):("[^"]*"|\S+)', lambda m: m.group(1).strip('"'), q)
    return re.sub(r"\s+", " ", q).strip()


# ---- main -------------------------------------------------------------------
def run(query, n, engines, mode, max_pages, headful, max_per_engine=None):
    ok, seen, results = make_filter(query), set(), []
    f = Fetcher(mode, headful)
    try:
        for name in engines:
            if len(results) >= n:
                break
            eng = ENGINES[name]
            prev, idle, got, qe = None, 0, 0, query
            force_browser = eng.get("force_browser", False) and mode != "never"
            log(f"[{name}]")
            for i in range(max_pages):
                url = eng["build"](qe, i, prev)
                if not url:
                    break
                html, how = f.get(url, force_browser=force_browser, waiter=eng.get("waiter"))
                if html is None:
                    break
                if how == "camoufox":
                    force_browser = True  # ponytail: sticky — engine needed browser, keep using it for session cookies
                prev = BeautifulSoup(html, "html.parser")
                page = eng["parse"](prev)
                # soft block: empty page 0 via http → retry via browser
                if not page and i == 0 and how == "http" and mode == "auto":
                    html, _ = f.get(url, force_browser=True, waiter=eng.get("waiter"))
                    force_browser = True
                    prev = BeautifulSoup(html or "", "html.parser")
                    page = eng["parse"](prev)
                # no results for dork → relax operators, post-filter still applies
                if not page and i == 0 and html and qe == query and relax(query) != query:
                    qe = relax(query)
                    log(f"  no results for dork -> relaxed: {qe!r}")
                    url2 = eng["build"](qe, 0, None)
                    # always use camoufox for relaxed retry — avoids session break
                    html, how2 = f.get(url2, force_browser=(mode != "never"), waiter=eng.get("waiter"))
                    if how2 == "camoufox":
                        force_browser = True
                    prev = BeautifulSoup(html or "", "html.parser")
                    page = eng["parse"](prev)
                    # if relaxed still returns nothing via browser, give up on this engine
                    if not page:
                        log(f"  no results after relax, skipping {name}")
                        break
                new = 0
                for u, t in page:
                    key = u.split("#")[0].rstrip("/")
                    if key in seen or not ok(u):
                        continue
                    seen.add(key)
                    results.append({"url": u, "title": t, "engine": name})
                    new += 1
                got += new
                log(f"  page {i + 1} ({how}): {len(page)} parsed, {new} new, total {len(results)}")
                idle = 0 if new else idle + 1
                if len(results) >= n or idle >= 2 or not page or (max_per_engine and got >= max_per_engine):
                    break
                time.sleep(random.uniform(1.2, 2.8))
            log(f"  {name}: +{got}")
    finally:
        f.close()
    return results[:n]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("query")
    ap.add_argument("-n", type=int, default=50, help="target number of URLs")
    ap.add_argument("--engines", default=",".join(DEFAULT_ORDER))
    ap.add_argument("--browser", choices=["auto", "always", "never"], default="auto")
    ap.add_argument("--max-pages", type=int, default=15)
    ap.add_argument("--max-per-engine", type=int, default=None, help="cap results per engine so all engines get a turn")
    ap.add_argument("--headful", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    engines = [e for e in a.engines.split(",") if e in ENGINES]
    if not engines:
        sys.exit(f"no valid engines; choose from {','.join(ENGINES)}")
    res = run(a.query, a.n, engines, a.browser, a.max_pages, a.headful, a.max_per_engine)
    if a.json:
        print(json.dumps(res, indent=1))
    else:
        print("\n".join(r["url"] for r in res))
    if len(res) < a.n:
        log(f"only {len(res)}/{a.n} found")


if __name__ == "__main__":
    main()
