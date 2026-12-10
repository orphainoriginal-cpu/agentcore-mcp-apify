#!/usr/bin/env python3
"""
agent_web_tools.py - High-demand, SSRF-safe Web Extraction & Site Audit tools
-----------------------------------------------------------------------------
Zero-dependency Python 3.9+ stdlib module powering paid MCP/x402 agent endpoints:
1. `run_web_extract(url, max_chars=12000)`: Clean HTML -> Markdown + JSON-LD +
   OpenGraph + headings + links + tables + contact signals for AI agents.
2. `run_site_audit(url)`: Single-call HTTP/TLS/Security-Headers/DNS-Email/SEO/
   Agent-Readiness/Tech-Stack audit with 0-100 score and prioritized issues.
"""

from __future__ import annotations

from datetime import datetime, timezone
from html.parser import HTMLParser
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request


def _ssl_context() -> ssl.SSLContext:
    paths = ssl.get_default_verify_paths()
    if paths.cafile and os.path.exists(paths.cafile):
        return ssl.create_default_context(cafile=paths.cafile)
    for cafile in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/private/etc/ssl/cert.pem"):
        if os.path.exists(cafile):
            return ssl.create_default_context(cafile=cafile)
    return ssl.create_default_context()


SSL_CTX = _ssl_context()
USER_AGENT = (
    "Mozilla/5.0 (compatible; AgentCoreBot/2.1; +https://agent-core-m4wc52nfaq-ey.a.run.app/offer)"
)
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MB cap

EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,12}\b")
PHONE_RE = re.compile(r"(?:\+\d{1,3}[\s\-./]?)?(?:\(?\d{2,5}\)?[\s\-./]?)\d{3,5}[\s\-./]?\d{2,6}")


def _normalize_url(raw_url: str) -> tuple[str | None, str | None]:
    u = (raw_url or "").strip()
    if not u:
        return None, "url parameter is required"
    if not re.match(r"^https?://", u, re.I):
        u = "https://" + u
    parsed = urllib.parse.urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None, "Invalid http(s) URL"
    return u, None


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _validate_public_host(url: str) -> tuple[str | None, list[str], str | None]:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "metadata.google.internal", "metadata"):
        return None, [], "Target host is not allowed (private/internal host blocked)"
    if host.endswith((".local", ".internal", ".localhost")):
        return None, [], "Internal hostnames are blocked"
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return host, [], f"DNS resolution failed for {host}: {exc}"
    ips = sorted({info[4][0] for info in infos if info and info[4]})
    if not ips:
        return host, [], f"No IP addresses resolved for {host}"
    for ip_str in ips:
        if not _is_public_ip(ip_str):
            return host, ips, f"Target resolves to non-public IP ({ip_str}); blocked for SSRF safety"
    return host, ips, None


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, hops: list):
        self.hops = hops

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urllib.parse.urljoin(req.full_url, newurl)
        _, _, err = _validate_public_host(abs_url)
        if err:
            raise urllib.error.URLError(f"Redirect blocked: {err}")
        self.hops.append({"status": code, "from": req.full_url, "to": abs_url})
        if len(self.hops) > 6:
            raise urllib.error.URLError("Too many redirects (>6)")
        return super().redirect_request(req, fp, code, msg, headers, abs_url)


def _safe_fetch(url: str, timeout: int = 12, max_bytes: int = MAX_BODY_BYTES) -> dict:
    norm, err = _normalize_url(url)
    if err or not norm:
        return {"ok": False, "error": err or "Invalid URL"}
    host, ips, host_err = _validate_public_host(norm)
    if host_err:
        return {"ok": False, "error": host_err, "host": host}

    hops: list[dict] = []
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=SSL_CTX),
        _SafeRedirectHandler(hops),
    )
    req = urllib.request.Request(
        norm,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9,de;q=0.8",
        },
        method="GET",
    )
    t0 = time.monotonic()
    status = 0
    headers_map: dict[str, str] = {}
    final_url = norm
    raw = b""
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            final_url = resp.geturl()
            headers_map = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(max_bytes)
    except urllib.error.HTTPError as he:
        status = int(he.code)
        final_url = he.geturl() if hasattr(he, "geturl") else norm
        headers_map = {k.lower(): v for k, v in (he.headers.items() if he.headers else [])}
        try:
            raw = he.read(min(max_bytes, 262144))
        except Exception:
            raw = b""
    except Exception as exc:
        return {
            "ok": False,
            "error": f"Fetch failed: {exc}",
            "url": norm,
            "host": host,
            "ips": ips,
            "latency_ms": round((time.monotonic() - t0) * 1000, 1),
        }

    latency_ms = round((time.monotonic() - t0) * 1000, 1)
    ctype = headers_map.get("content-type", "")
    charset = "utf-8"
    m = re.search(r"charset=([a-zA-Z0-9_\-]+)", ctype, re.I)
    if m:
        charset = m.group(1)
    text = raw.decode(charset, errors="replace")
    return {
        "ok": True,
        "requested_url": norm,
        "final_url": final_url,
        "host": urllib.parse.urlparse(final_url).hostname or host,
        "ips": ips,
        "status": status,
        "latency_ms": latency_ms,
        "content_type": ctype,
        "content_bytes": len(raw),
        "headers": headers_map,
        "redirects": hops,
        "text": text,
    }


class _StructuredHTMLParser(HTMLParser):
    SKIP_TAGS = {"script", "style", "noscript", "svg", "iframe", "template"}
    NOISE_TAGS = {"nav", "footer", "aside"}
    BLOCK_TAGS = {"p", "div", "section", "article", "main", "header", "br", "hr", "blockquote", "pre"}
    HEADING_TAGS = {"h1", "h2", "h3", "h4", "h5", "h6"}

    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title = ""
        self.lang = ""
        self.meta: dict[str, str] = {}
        self.canonical = ""
        self.json_ld: list = []
        self.headings: list[dict] = []
        self.links: list[dict] = []
        self.tables: list[list[list[str]]] = []

        self._skip_depth = 0
        self._noise_depth = 0
        self._in_title = False
        self._in_json_ld = False
        self._json_ld_buf: list[str] = []
        self._cur_heading: str | None = None
        self._heading_buf: list[str] = []
        self._cur_link_href: str | None = None
        self._link_buf: list[str] = []
        self._md_chunks: list[str] = []
        self._in_table = False
        self._cur_table: list[list[str]] = []
        self._cur_row: list[str] = []
        self._in_cell = False
        self._cell_buf: list[str] = []
        self._has_viewport = False
        self._script_srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]):
        t = tag.lower()
        attr = {k.lower(): (v or "") for k, v in attrs}

        if t == "html" and attr.get("lang"):
            self.lang = attr["lang"].strip()
        elif t == "title":
            self._in_title = True
        elif t == "meta":
            name = (attr.get("name") or attr.get("property") or "").strip().lower()
            content = (attr.get("content") or "").strip()
            if name and content:
                if name == "viewport":
                    self._has_viewport = True
                if name in (
                    "description",
                    "keywords",
                    "author",
                    "robots",
                    "generator",
                    "og:title",
                    "og:description",
                    "og:type",
                    "og:image",
                    "og:site_name",
                    "twitter:title",
                    "twitter:description",
                ):
                    self.meta[name] = content[:500]
        elif t == "link":
            rel = (attr.get("rel") or "").lower()
            href = (attr.get("href") or "").strip()
            if "canonical" in rel and href:
                self.canonical = urllib.parse.urljoin(self.base_url, href)
        elif t == "script":
            if attr.get("src"):
                self._script_srcs.append(attr["src"][:200])
            if (attr.get("type") or "").strip().lower() == "application/ld+json":
                self._in_json_ld = True
                self._json_ld_buf = []
                return
            self._skip_depth += 1
            return

        if t in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        if t in self.NOISE_TAGS:
            self._noise_depth += 1

        if self._skip_depth > 0:
            return

        if t in self.HEADING_TAGS:
            self._cur_heading = t
            self._heading_buf = []
            lvl = int(t[1])
            if self._noise_depth == 0:
                self._md_chunks.append(f"\n\n{'#' * lvl} ")
        elif t == "li" and self._noise_depth == 0:
            self._md_chunks.append("\n- ")
        elif t in self.BLOCK_TAGS and self._noise_depth == 0:
            self._md_chunks.append("\n\n" if t != "br" else "\n")
        elif t == "a" and attr.get("href"):
            href = attr["href"].strip()
            if href and not href.startswith(("javascript:", "mailto:", "tel:", "#")):
                self._cur_link_href = urllib.parse.urljoin(self.base_url, href)
                self._link_buf = []
        elif t == "table":
            self._in_table = True
            self._cur_table = []
        elif t == "tr" and self._in_table:
            self._cur_row = []
        elif t in ("td", "th") and self._in_table:
            self._in_cell = True
            self._cell_buf = []

    def handle_endtag(self, tag: str):
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "script" and self._in_json_ld:
            self._in_json_ld = False
            raw_ld = "".join(self._json_ld_buf).strip()
            if raw_ld and len(self.json_ld) < 8:
                try:
                    self.json_ld.append(json.loads(raw_ld))
                except Exception:
                    pass
            return

        if t in self.SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if t in self.NOISE_TAGS:
            self._noise_depth = max(0, self._noise_depth - 1)

        if self._skip_depth > 0:
            return

        if t == self._cur_heading:
            txt = re.sub(r"\s+", " ", "".join(self._heading_buf)).strip()
            if txt and len(self.headings) < 60:
                self.headings.append({"level": int(t[1]), "text": txt[:200]})
            if self._noise_depth == 0:
                self._md_chunks.append("\n")
            self._cur_heading = None
            self._heading_buf = []
        elif t == "a" and self._cur_link_href:
            txt = re.sub(r"\s+", " ", "".join(self._link_buf)).strip()
            if len(self.links) < 120:
                self.links.append({"text": txt[:140], "url": self._cur_link_href})
            self._cur_link_href = None
            self._link_buf = []
        elif t in ("td", "th") and self._in_cell:
            cell = re.sub(r"\s+", " ", "".join(self._cell_buf)).strip()
            self._cur_row.append(cell[:160])
            self._in_cell = False
            self._cell_buf = []
        elif t == "tr" and self._in_table:
            if any(self._cur_row):
                self._cur_table.append(self._cur_row)
            self._cur_row = []
        elif t == "table" and self._in_table:
            if self._cur_table and len(self.tables) < 6:
                self.tables.append(self._cur_table[:25])
            self._in_table = False
            self._cur_table = []

    def handle_data(self, data: str):
        if self._in_json_ld:
            self._json_ld_buf.append(data)
            return
        if self._in_title:
            self.title += data
            return
        if self._skip_depth > 0:
            return
        if self._cur_heading:
            self._heading_buf.append(data)
        if self._cur_link_href is not None:
            self._link_buf.append(data)
        if self._in_cell:
            self._cell_buf.append(data)
        if self._noise_depth == 0:
            cleaned = re.sub(r"[ \t\r\f\v]+", " ", data)
            if cleaned.strip():
                self._md_chunks.append(cleaned)

    def markdown(self, max_chars: int = 12000) -> str:
        raw = "".join(self._md_chunks)
        raw = re.sub(r"\n[ \t]+", "\n", raw)
        raw = re.sub(r"\n{3,}", "\n\n", raw).strip()
        if len(raw) > max_chars:
            return raw[:max_chars].rstrip() + "\n\n...[truncated]"
        return raw


def run_web_extract(url: str, max_chars: int = 12000) -> dict:
    """Fetch any public web page and convert HTML into clean LLM-ready Markdown + structured JSON."""
    cap = max(500, min(int(max_chars or 12000), 40000))
    fetched = _safe_fetch(url, timeout=12)
    if not fetched.get("ok"):
        return fetched

    html_text = fetched["text"]
    ctype = fetched.get("content_type", "").lower()
    if "application/json" in ctype:
        try:
            parsed_json = json.loads(html_text)
        except Exception:
            parsed_json = None
        return {
            "ok": True,
            "url": fetched["final_url"],
            "status": fetched["status"],
            "content_type": ctype,
            "latency_ms": fetched["latency_ms"],
            "json_body": parsed_json if parsed_json is not None else html_text[:cap],
        }

    parser = _StructuredHTMLParser(fetched["final_url"])
    parser.feed(html_text)
    parser.close()

    md = parser.markdown(max_chars=cap)
    words = len(re.findall(r"\b\w+\b", md))

    # Deduplicate links & contacts
    seen_urls: set[str] = set()
    clean_links = []
    socials: dict[str, str] = {}
    for lk in parser.links:
        u = lk["url"]
        if u in seen_urls:
            continue
        seen_urls.add(u)
        clean_links.append(lk)
        ul = u.lower()
        for plat, needle in (
            ("github", "github.com/"),
            ("linkedin", "linkedin.com/"),
            ("x", "x.com/"),
            ("twitter", "twitter.com/"),
            ("youtube", "youtube.com/"),
        ):
            if needle in ul and plat not in socials:
                socials[plat] = u

    emails = sorted({e.lower() for e in EMAIL_RE.findall(html_text) if not e.lower().endswith((".png", ".jpg", ".svg", ".webp"))})[:15]

    return {
        "ok": True,
        "requested_url": fetched["requested_url"],
        "final_url": fetched["final_url"],
        "status": fetched["status"],
        "latency_ms": fetched["latency_ms"],
        "content_bytes": fetched["content_bytes"],
        "title": re.sub(r"\s+", " ", parser.title).strip()[:300],
        "lang": parser.lang or None,
        "canonical": parser.canonical or None,
        "meta": parser.meta,
        "word_count": words,
        "reading_time_min": round(words / 220.0, 2),
        "headings": parser.headings[:40],
        "json_ld": parser.json_ld[:5],
        "tables": parser.tables[:4],
        "contacts": {"emails": emails, "socials": socials},
        "links_count": len(clean_links),
        "links": clean_links[:40],
        "markdown": md,
    }


def _check_tls(host: str, port: int = 443, timeout: int = 6) -> dict:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with SSL_CTX.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                tls_ver = ssock.version()
        subj = dict(x[0] for x in cert.get("subject", []) if x)
        issuer = dict(x[0] for x in cert.get("issuer", []) if x)
        not_after = cert.get("notAfter")
        days_left = None
        if not_after:
            dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = round((dt - datetime.now(timezone.utc)).total_seconds() / 86400.0, 1)
        return {
            "ok": True,
            "tls_version": tls_ver,
            "common_name": subj.get("commonName"),
            "issuer": issuer.get("organizationName") or issuer.get("commonName"),
            "not_after": not_after,
            "days_until_expiry": days_left,
            "san_count": len(cert.get("subjectAltName") or []),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:180]}


def _doh_query(name: str, rtype: str) -> list[str]:
    try:
        url = f"https://dns.google/resolve?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rtype)}"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=5, context=SSL_CTX) as resp:
            data = json.loads(resp.read().decode("utf-8", "ignore"))
        return [str(a.get("data", "")).strip('"') for a in (data.get("Answer") or []) if a.get("data")]
    except Exception:
        return []


def _quick_probe(url: str, timeout: int = 5) -> dict:
    _, _, err = _validate_public_host(url)
    if err:
        return {"present": False, "status": 0}
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
            sample = resp.read(2048).decode("utf-8", "ignore")
            return {"present": resp.status == 200 and bool(sample.strip()), "status": resp.status}
    except urllib.error.HTTPError as he:
        return {"present": False, "status": int(he.code)}
    except Exception:
        return {"present": False, "status": 0}


def _detect_tech(headers: dict[str, str], html: str, script_srcs: list[str], meta: dict[str, str]) -> list[str]:
    found: list[str] = []
    joined_scripts = " ".join(script_srcs).lower()
    html_l = html[:60000].lower()
    srv = (headers.get("server") or "").lower()
    powered = (headers.get("x-powered-by") or "").lower()
    gen = (meta.get("generator") or "").lower()

    checks = [
        ("Cloudflare", "cloudflare" in srv or "cf-ray" in headers),
        ("Google Cloud Run / GFE", "google frontend" in srv or "gfe" in srv or "cloud-trace-context" in headers),
        ("Nginx", "nginx" in srv),
        ("Apache", "apache" in srv),
        ("Vercel", "vercel" in srv or "x-vercel-id" in headers),
        ("Netlify", "netlify" in srv or "x-nf-request-id" in headers),
        ("Next.js", "__next_data__" in html_l or "/_next/static" in joined_scripts or "next.js" in powered),
        ("React", "react" in joined_scripts or "data-reactroot" in html_l),
        ("Vue/Nuxt", "__nuxt" in html_l or "vue" in joined_scripts),
        ("WordPress", "wp-content/" in html_l or "wordpress" in gen),
        ("Shopify", "cdn.shopify.com" in html_l or "x-shopify-stage" in headers),
        ("Wix", "wixstatic.com" in html_l or "wix" in gen),
        ("Squarespace", "squarespace.com" in html_l or "squarespace" in gen),
        ("Stripe", "js.stripe.com" in joined_scripts),
        ("Google Analytics / GTM", "googletagmanager.com" in joined_scripts or "gtag(" in html_l),
    ]
    for label, hit in checks:
        if hit:
            found.append(label)
    return found


class _BFSGParser(HTMLParser):
    """Lightweight stdlib HTML accessibility & BFSG/WCAG 2.1 AA static auditor."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.html_lang: str = ""
        self.images_total: int = 0
        self.images_missing_alt: int = 0
        self.inputs_total: int = 0
        self.inputs_unlabeled: int = 0
        self.label_fors: set[str] = set()
        self._input_ids: list[tuple[str, bool]] = []
        self._in_label: int = 0
        self.has_main_landmark: bool = False
        self.has_skip_link: bool = False
        self.has_accessibility_statement: bool = False
        self.has_impressum: bool = False
        self.has_privacy: bool = False
        self.empty_buttons: int = 0
        self.empty_links: int = 0
        self._in_btn: bool = False
        self._btn_has_label: bool = False
        self._btn_text: list[str] = []
        self._in_a: bool = False
        self._a_has_label: bool = False
        self._a_href: str = ""
        self._a_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]):
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if t == "html":
            self.html_lang = amap.get("lang", "").strip()
        elif t == "main" or amap.get("role", "").lower() == "main":
            self.has_main_landmark = True
        elif t == "label":
            self._in_label += 1
            if amap.get("for", "").strip():
                self.label_fors.add(amap["for"].strip())
        elif t == "img":
            self.images_total += 1
            alt = amap.get("alt")
            role = amap.get("role", "").lower()
            aria_hidden = amap.get("aria-hidden", "").lower() == "true"
            # Missing alt attribute completely (not even empty alt="" for decorative images)
            if alt is None and role not in ("presentation", "none") and not aria_hidden:
                self.images_missing_alt += 1
        elif t in ("input", "select", "textarea"):
            itype = amap.get("type", "text").lower()
            if itype not in ("hidden", "submit", "button", "reset", "image"):
                self.inputs_total += 1
                has_inline_label = bool(
                    self._in_label > 0
                    or amap.get("aria-label", "").strip()
                    or amap.get("aria-labelledby", "").strip()
                    or amap.get("title", "").strip()
                )
                self._input_ids.append((amap.get("id", "").strip(), has_inline_label))
        elif t == "button":
            self._in_btn = True
            self._btn_has_label = bool(amap.get("aria-label", "").strip() or amap.get("aria-labelledby", "").strip() or amap.get("title", "").strip())
            self._btn_text = []
        elif t == "a":
            href = amap.get("href", "").strip()
            self._in_a = True
            self._a_href = href
            self._a_has_label = bool(amap.get("aria-label", "").strip() or amap.get("aria-labelledby", "").strip() or amap.get("title", "").strip())
            self._a_text = []
            hl = href.lower()
            if hl.startswith("#") and any(k in hl for k in ("main", "content", "inhalt", "skip")):
                self.has_skip_link = True
            if any(k in hl for k in ("barrierefrei", "accessibility", "a11y", "bfsg")):
                self.has_accessibility_statement = True
            if "impressum" in hl or "legal-notice" in hl:
                self.has_impressum = True
            if "datenschutz" in hl or "privacy" in hl:
                self.has_privacy = True
        if self._in_a and t == "img" and (amap.get("alt") or "").strip():
            self._a_has_label = True
        if self._in_btn and t == "img" and (amap.get("alt") or "").strip():
            self._btn_has_label = True

    def handle_endtag(self, tag: str):
        t = tag.lower()
        if t == "label" and self._in_label > 0:
            self._in_label -= 1
        elif t == "button" and self._in_btn:
            txt = "".join(self._btn_text).strip()
            if not txt and not self._btn_has_label:
                self.empty_buttons += 1
            self._in_btn = False
        elif t == "a" and self._in_a:
            txt = "".join(self._a_text).strip()
            tl = txt.lower()
            if any(k in tl for k in ("zum inhalt", "skip to content", "skip to main")):
                self.has_skip_link = True
            if any(k in tl for k in ("barrierefreiheit", "accessibility statement", "barrierefrei")):
                self.has_accessibility_statement = True
            if "impressum" in tl:
                self.has_impressum = True
            if "datenschutz" in tl or "privacy" in tl:
                self.has_privacy = True
            if self._a_href and not txt and not self._a_has_label:
                self.empty_links += 1
            self._in_a = False

    def handle_data(self, data: str):
        if self._in_btn:
            self._btn_text.append(data)
        if self._in_a:
            self._a_text.append(data)

    def finalize(self):
        unlabeled = 0
        for iid, inline_ok in self._input_ids:
            if not inline_ok and (not iid or iid not in self.label_fors):
                unlabeled += 1
        self.inputs_unlabeled = unlabeled


def _analyze_bfsg_accessibility(html_text: str, h1_count: int, has_viewport: bool) -> dict:
    """Analyze German BFSG (Barrierefreiheitsstärkungsgesetz) & WCAG 2.1 AA technical compliance."""
    bp = _BFSGParser()
    try:
        bp.feed(html_text)
        bp.close()
    except Exception:
        pass
    bp.finalize()

    bfsg_score = 100
    bfsg_issues: list[dict] = []

    if not bp.has_accessibility_statement:
        bfsg_score -= 22
        bfsg_issues.append({"severity": "high", "wcag": "BFSG § 14 / Anlage 3", "issue": "Keine Barrierefreiheitserklärung verlinkt (gesetzliche Pflicht für B2C-Online-Shops seit 28.06.2025)"})
    if not bp.html_lang:
        bfsg_score -= 12
        bfsg_issues.append({"severity": "medium", "wcag": "WCAG 3.1.1 (A)", "issue": "Fehlendes lang-Attribut im <html>-Tag (Screenreader erkennen Sprache nicht)"})
    if bp.images_missing_alt > 0:
        pen = min(20, 6 + bp.images_missing_alt * 2)
        bfsg_score -= pen
        bfsg_issues.append({"severity": "high" if bp.images_missing_alt >= 5 else "medium", "wcag": "WCAG 1.1.1 (A)", "issue": f"{bp.images_missing_alt} von {bp.images_total} Bildern ohne alt-Attribut"})
    if bp.inputs_unlabeled > 0:
        pen = min(18, 6 + bp.inputs_unlabeled * 3)
        bfsg_score -= pen
        bfsg_issues.append({"severity": "high" if bp.inputs_unlabeled >= 3 else "medium", "wcag": "WCAG 1.3.1 / 3.3.2 (A)", "issue": f"{bp.inputs_unlabeled} von {bp.inputs_total} Formularfeldern ohne verknüpftes Label/aria-label"})
    if bp.empty_buttons + bp.empty_links >= 3:
        pen = min(15, 5 + (bp.empty_buttons + bp.empty_links))
        bfsg_score -= pen
        bfsg_issues.append({"severity": "medium", "wcag": "WCAG 2.4.4 / 4.1.2 (A)", "issue": f"{bp.empty_buttons} leere Buttons & {bp.empty_links} leere Links ohne zugänglichen Namen"})
    if not bp.has_main_landmark:
        bfsg_score -= 8
        bfsg_issues.append({"severity": "low", "wcag": "WCAG 1.3.1 / 2.4.1", "issue": "Kein <main>-Landmark für Tastatur- & Screenreader-Navigation"})
    if not bp.has_skip_link:
        bfsg_score -= 5
        bfsg_issues.append({"severity": "low", "wcag": "WCAG 2.4.1 (A)", "issue": "Kein Skip-Link ('Zum Inhalt springen') erkannt"})
    if h1_count == 0:
        bfsg_score -= 6
        bfsg_issues.append({"severity": "medium", "wcag": "WCAG 1.3.1 / 2.4.6", "issue": "Keine <h1>-Hauptüberschrift vorhanden"})
    if not has_viewport:
        bfsg_score -= 8
        bfsg_issues.append({"severity": "medium", "wcag": "WCAG 1.4.10 (AA)", "issue": "Fehlender Mobile-Viewport (Reflow/Zoom eingeschränkt)"})

    bfsg_score = max(0, min(100, bfsg_score))
    risk = "HOCH" if bfsg_score < 65 or not bp.has_accessibility_statement else ("MITTEL" if bfsg_score < 85 else "NIEDRIG")

    return {
        "bfsg_score": bfsg_score,
        "bfsg_risk": risk,
        "html_lang": bp.html_lang or None,
        "has_accessibility_statement_link": bp.has_accessibility_statement,
        "has_impressum_link": bp.has_impressum,
        "has_privacy_link": bp.has_privacy,
        "images_total": bp.images_total,
        "images_missing_alt": bp.images_missing_alt,
        "inputs_total": bp.inputs_total,
        "inputs_unlabeled": bp.inputs_unlabeled,
        "empty_buttons": bp.empty_buttons,
        "empty_links": bp.empty_links,
        "has_main_landmark": bp.has_main_landmark,
        "has_skip_link": bp.has_skip_link,
        "issues_count": len(bfsg_issues),
        "issues": bfsg_issues,
    }


def run_site_audit(url: str) -> dict:
    """Run a comprehensive single-call HTTP, TLS, Security Headers, DNS/Email, SEO, Tech & Agent-Readiness audit."""
    fetched = _safe_fetch(url, timeout=12)
    if not fetched.get("ok"):
        return fetched

    final_url = fetched["final_url"]
    parsed = urllib.parse.urlparse(final_url)
    host = (parsed.hostname or fetched["host"] or "").lower()
    origin = f"{parsed.scheme}://{parsed.netloc}"
    headers = fetched["headers"]
    html_text = fetched["text"]

    parser = _StructuredHTMLParser(final_url)
    parser.feed(html_text)
    parser.close()

    tls = _check_tls(host, parsed.port or 443) if parsed.scheme == "https" else {"ok": False, "error": "Site is not using HTTPS"}

    sec_header_keys = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    ]
    sec_headers = {k: (headers.get(k) is not None) for k in sec_header_keys}

    # DNS / Email checks (APEX domain fallback for www.*)
    apex = host[4:] if host.startswith("www.") else host
    mx = _doh_query(apex, "MX")
    txt = _doh_query(apex, "TXT")
    dmarc = _doh_query(f"_dmarc.{apex}", "TXT")
    has_spf = any("v=spf1" in t.lower() for t in txt)
    has_dmarc = any("v=dmarc1" in t.lower() for t in dmarc)

    # Crawlability & Agent-Readiness probes
    robots = _quick_probe(f"{origin}/robots.txt")
    sitemap = _quick_probe(f"{origin}/sitemap.xml")
    llms_txt = _quick_probe(f"{origin}/llms.txt")
    agent_card = _quick_probe(f"{origin}/.well-known/agent.json")

    title_clean = re.sub(r"\s+", " ", parser.title).strip()
    desc_clean = parser.meta.get("description", "")
    h1_count = sum(1 for h in parser.headings if h["level"] == 1)
    tech_stack = _detect_tech(headers, html_text, parser._script_srcs, parser.meta)

    score = 100
    issues: list[dict] = []

    if parsed.scheme != "https" or not tls.get("ok"):
        score -= 25
        issues.append({"severity": "high", "category": "security", "issue": "HTTPS/TLS missing or invalid"})
    elif tls.get("days_until_expiry") is not None and tls["days_until_expiry"] < 21:
        score -= 10
        issues.append({"severity": "high", "category": "security", "issue": f"TLS certificate expires in {tls['days_until_expiry']} days"})

    if fetched["status"] >= 400:
        score -= 25
        issues.append({"severity": "high", "category": "availability", "issue": f"HTTP status {fetched['status']}"})
    if fetched["latency_ms"] > 2000:
        score -= 10
        issues.append({"severity": "medium", "category": "performance", "issue": f"Slow response latency ({fetched['latency_ms']} ms)"})

    missing_sec = [k for k, present in sec_headers.items() if not present]
    if len(missing_sec) >= 4:
        score -= 12
        issues.append({"severity": "medium", "category": "security", "issue": f"Missing {len(missing_sec)}/6 key security headers: {', '.join(missing_sec)}"})
    elif missing_sec:
        score -= 5
        issues.append({"severity": "low", "category": "security", "issue": f"Missing security headers: {', '.join(missing_sec)}"})

    if not title_clean:
        score -= 10
        issues.append({"severity": "medium", "category": "seo", "issue": "Missing <title> tag"})
    if not desc_clean:
        score -= 6
        issues.append({"severity": "low", "category": "seo", "issue": "Missing meta description"})
    if not parser._has_viewport:
        score -= 10
        issues.append({"severity": "medium", "category": "mobile", "issue": "Missing responsive viewport meta tag"})
    if h1_count == 0:
        score -= 5
        issues.append({"severity": "low", "category": "seo", "issue": "No <h1> heading found"})
    if mx and not (has_spf and has_dmarc):
        score -= 6
        issues.append({"severity": "medium", "category": "email", "issue": f"Email auth incomplete (SPF={has_spf}, DMARC={has_dmarc})"})
    if not robots["present"]:
        score -= 3
        issues.append({"severity": "low", "category": "crawl", "issue": "No /robots.txt found"})

    score = max(0, min(100, score))
    bfsg = _analyze_bfsg_accessibility(html_text, h1_count, parser._has_viewport)

    return {
        "ok": True,
        "requested_url": fetched["requested_url"],
        "final_url": final_url,
        "host": host,
        "ips": fetched["ips"],
        "score": score,
        "grade": "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 60 else "D")),
        "bfsg_accessibility": bfsg,
        "http": {
            "status": fetched["status"],
            "latency_ms": fetched["latency_ms"],
            "content_bytes": fetched["content_bytes"],
            "redirect_count": len(fetched["redirects"]),
            "redirects": fetched["redirects"],
            "server": headers.get("server"),
        },
        "tls": tls,
        "security_headers": sec_headers,
        "dns_email": {
            "domain": apex,
            "mx_records": mx[:5],
            "spf_present": has_spf,
            "dmarc_present": has_dmarc,
        },
        "seo_mobile": {
            "title": title_clean[:200],
            "title_length": len(title_clean),
            "meta_description_length": len(desc_clean),
            "h1_count": h1_count,
            "viewport_mobile_ready": parser._has_viewport,
            "canonical": parser.canonical or None,
            "has_open_graph": any(k.startswith("og:") for k in parser.meta),
            "json_ld_blocks": len(parser.json_ld),
        },
        "agent_readiness": {
            "robots_txt": robots,
            "sitemap_xml": sitemap,
            "llms_txt": llms_txt,
            "a2a_agent_card": agent_card,
        },
        "tech_stack": tech_stack,
        "issues_count": len(issues),
        "issues": issues,
    }


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    mode = sys.argv[2] if len(sys.argv) > 2 else "extract"
    out = run_site_audit(target) if mode == "audit" else run_web_extract(target, max_chars=1500)
    print(json.dumps(out, indent=2, ensure_ascii=False))
