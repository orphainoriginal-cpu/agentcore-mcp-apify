#!/usr/bin/env python3
"""
agent_parallel_tools.py - 8 Parallel High-Demand Live Data x402 Endpoints
-------------------------------------------------------------------------
Zero-dependency Python 3.9+ stdlib module adding 8 distinct Base-USDC x402 APIs:
  1. run_crypto_ohlc(symbol, interval)      - Live candles + RSI-14, SMA-7/20, volatility & trend
  2. run_fx_rates(base, target, amount)     - Live ECB FX rates & conversion (Frankfurter API)
  3. run_github_repo_intel(repo)            - GitHub repo health, stars, release & activity score
  4. run_ssl_cert_audit(host, port)         - Deep live TLS/SSL certificate, SANs, expiry & cipher audit
  5. run_package_intel(ecosystem, name)     - PyPI / npm package freshness, license & metadata audit
  6. run_hackernews_pulse(query, limit)     - Live Hacker News top/trending tech & AI story feed
  7. run_ens_resolve(name)                  - Live ENS / EVM address metadata & contract check
  8. run_sec_edgar_search(ticker)           - Live SEC EDGAR CIK + latest 10-K/10-Q/8-K filings
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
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
UA = "AgentCoreParallelTools/1.0 (contact: muhsaljohn@gmail.com)"
_CACHE: dict[str, tuple[float, object]] = {}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _http_json(url: str, timeout: float = 10.0, headers: dict | None = None, payload: dict | None = None) -> tuple[int, object]:
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data = None
    method = "GET"
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
        method = "POST"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        return exc.code, {"error": exc.read().decode("utf-8", "replace")[:200]}
    except Exception as exc:
        return 0, {"error": str(exc)[:180]}


# ---------------------------------------------------------------------------
# 1. Crypto Technicals & OHLC (/v1/agent/crypto-ohlc)
# ---------------------------------------------------------------------------
def run_crypto_ohlc(symbol: str = "BTCUSDT", interval: str = "1h") -> dict:
    sym = re.sub(r"[^A-Z0-9]", "", str(symbol or "BTCUSDT").upper())
    if len(sym) <= 5 and not sym.endswith(("USDT", "USDC", "USD")):
        sym = sym + "USDT"
    itv = str(interval or "1h").strip().lower()
    if itv not in ("5m", "15m", "1h", "4h", "1d"):
        itv = "1h"

    closes: list[float] = []
    highs: list[float] = []
    lows: list[float] = []
    vols: list[float] = []
    source = "binance-klines-live"

    st, data = _http_json(f"https://api.binance.com/api/v3/klines?symbol={urllib.parse.quote(sym)}&interval={itv}&limit=30", timeout=8.0)
    if st == 200 and isinstance(data, list) and len(data) >= 15:
        for k in data:
            highs.append(float(k[2]))
            lows.append(float(k[3]))
            closes.append(float(k[4]))
            vols.append(float(k[5]))
    else:
        # Fallback to Coinbase Exchange candles (e.g. BTC-USD)
        base_coin = sym.replace("USDT", "").replace("USDC", "").replace("USD", "") or "BTC"
        gran_map = {"5m": 300, "15m": 900, "1h": 3600, "4h": 21600, "1d": 86400}
        st2, d2 = _http_json(f"https://api.exchange.coinbase.com/products/{base_coin}-USD/candles?granularity={gran_map.get(itv, 3600)}", timeout=8.0)
        if st2 != 200 or not isinstance(d2, list) or len(d2) < 15:
            return {"ok": False, "error": f"Market candles unavailable for {sym}"}
        source = "coinbase-candles-live"
        for k in reversed(d2[:30]):
            lows.append(float(k[1]))
            highs.append(float(k[2]))
            closes.append(float(k[4]))
            vols.append(float(k[5]))

    # Compute RSI-14, SMA-7, SMA-20, Volatility
    deltas = [closes[i] - closes[i - 1] for i in range(1, len(closes))]
    gains = [max(0.0, d) for d in deltas[-14:]]
    losses = [abs(min(0.0, d)) for d in deltas[-14:]]
    avg_g = sum(gains) / 14.0
    avg_l = sum(losses) / 14.0
    rsi14 = 100.0 if avg_l == 0 else round(100.0 - (100.0 / (1.0 + avg_g / avg_l)), 2)
    sma7 = round(sum(closes[-7:]) / 7.0, 4)
    sma20 = round(sum(closes[-20:]) / min(20, len(closes)), 4)
    last_px = closes[-1]
    pct_change = round(((last_px - closes[0]) / closes[0]) * 100.0, 3) if closes[0] else 0.0
    rets = [(closes[i] - closes[i - 1]) / closes[i - 1] for i in range(1, len(closes)) if closes[i - 1]]
    mean_r = sum(rets) / len(rets) if rets else 0.0
    vol_pct = round(math.sqrt(sum((r - mean_r) ** 2 for r in rets) / max(1, len(rets))) * 100.0, 4)
    trend = "bullish" if last_px > sma7 > sma20 else "bearish" if last_px < sma7 < sma20 else "sideways"

    return {
        "ok": True,
        "checked_at": _utc_now(),
        "source": source,
        "symbol": sym,
        "interval": itv,
        "last_price": round(last_px, 6),
        "period_high": round(max(highs), 6),
        "period_low": round(min(lows), 6),
        "period_change_pct": pct_change,
        "indicators": {
            "rsi_14": rsi14,
            "sma_7": sma7,
            "sma_20": sma20,
            "candle_volatility_pct": vol_pct,
            "trend": trend,
            "rsi_zone": "overbought" if rsi14 >= 70 else "oversold" if rsi14 <= 30 else "neutral",
        },
        "candles_analyzed": len(closes),
        "latest_volume": round(vols[-1], 4),
    }


# ---------------------------------------------------------------------------
# 2. Live ECB FX Rates & Converter (/v1/agent/fx-rates)
# ---------------------------------------------------------------------------
def run_fx_rates(base: str = "EUR", target: str = "USD", amount: float = 100.0) -> dict:
    b = re.sub(r"[^A-Z]", "", str(base or "EUR").upper())[:3] or "EUR"
    t = re.sub(r"[^A-Z]", "", str(target or "").upper())[:3]
    try:
        amt = float(amount if amount not in (None, "") else 100.0)
    except Exception:
        amt = 100.0

    st, data = _http_json(f"https://api.frankfurter.app/latest?from={b}", timeout=8.0)
    if st != 200 or not isinstance(data, dict) or not isinstance(data.get("rates"), dict):
        return {"ok": False, "error": f"ECB FX rates unavailable for base {b}"}
    rates = data["rates"]
    conv = None
    if t and t in rates:
        conv = {"from": b, "to": t, "amount": amt, "rate": rates[t], "converted": round(amt * float(rates[t]), 4)}
    elif t == b:
        conv = {"from": b, "to": t, "amount": amt, "rate": 1.0, "converted": round(amt, 4)}
    return {
        "ok": True,
        "checked_at": _utc_now(),
        "source": "ecb-frankfurter-live",
        "date": data.get("date"),
        "base": b,
        "conversion": conv,
        "major_rates": {k: rates[k] for k in ("USD", "EUR", "GBP", "CHF", "JPY", "CAD", "AUD", "CNY") if k in rates},
        "total_currencies": len(rates),
    }


# ---------------------------------------------------------------------------
# 3. GitHub Repo Due-Diligence (/v1/agent/github-repo-intel)
# ---------------------------------------------------------------------------
def run_github_repo_intel(repo: str = "ethereum/go-ethereum") -> dict:
    clean = str(repo or "ethereum/go-ethereum").strip()
    clean = re.sub(r"^https?://github\.com/", "", clean).strip("/").removesuffix(".git")
    parts = [p for p in clean.split("/") if p]
    if len(parts) < 2:
        return {"ok": False, "error": "repo must be owner/name (e.g. ethereum/go-ethereum)"}
    slug = f"{parts[0]}/{parts[1]}"
    hdrs = {"Accept": "application/vnd.github+json"}
    st, d = _http_json(f"https://api.github.com/repos/{slug}", timeout=8.0, headers=hdrs)
    if st != 200 or not isinstance(d, dict) or not d.get("full_name"):
        return {"ok": False, "error": f"GitHub repo {slug} not found (HTTP {st})"}
    st_r, rel = _http_json(f"https://api.github.com/repos/{slug}/releases/latest", timeout=6.0, headers=hdrs)
    latest_rel = rel.get("tag_name") if (st_r == 200 and isinstance(rel, dict)) else None

    stars = int(d.get("stargazers_count") or 0)
    forks = int(d.get("forks_count") or 0)
    issues = int(d.get("open_issues_count") or 0)
    archived = bool(d.get("archived"))
    lic = (d.get("license") or {}).get("spdx_id") if isinstance(d.get("license"), dict) else None

    score = 50
    if stars >= 1000:
        score += 20
    elif stars >= 100:
        score += 10
    if forks >= 100:
        score += 10
    if lic and lic != "NOASSERTION":
        score += 10
    if latest_rel:
        score += 10
    if archived:
        score -= 40
    score = max(0, min(100, score))

    return {
        "ok": True,
        "checked_at": _utc_now(),
        "source": "github-rest-live",
        "repo": d.get("full_name"),
        "description": (d.get("description") or "")[:240],
        "language": d.get("language"),
        "license": lic,
        "stars": stars,
        "forks": forks,
        "open_issues": issues,
        "archived": archived,
        "default_branch": d.get("default_branch"),
        "pushed_at": d.get("pushed_at"),
        "latest_release": latest_rel,
        "topics": (d.get("topics") or [])[:12],
        "health_score": score,
    }


# ---------------------------------------------------------------------------
# 4. Deep TLS / SSL Certificate Audit (/v1/agent/ssl-cert-audit)
# ---------------------------------------------------------------------------
def run_ssl_cert_audit(host: str = "github.com", port: int = 443) -> dict:
    h = str(host or "github.com").strip().lower()
    h = re.sub(r"^https?://", "", h).split("/", 1)[0].split(":", 1)[0]
    if not h or "." not in h or h in ("localhost", "127.0.0.1") or h.endswith((".local", ".internal")):
        return {"ok": False, "error": "Public hostname required (e.g. github.com)"}
    try:
        p = int(port or 443)
        if p not in (443, 8443):
            p = 443
    except Exception:
        p = 443

    t0 = time.time()
    try:
        with socket.create_connection((h, p), timeout=7.0) as sock:
            with SSL_CTX.wrap_socket(sock, server_hostname=h) as ssock:
                cert = ssock.getpeercert() or {}
                tls_ver = ssock.version()
                cipher = ssock.cipher()
    except Exception as exc:
        return {"ok": False, "error": f"TLS handshake failed for {h}:{p}: {str(exc)[:160]}"}
    ms = int((time.time() - t0) * 1000)

    not_after = cert.get("notAfter")
    not_before = cert.get("notBefore")
    days_left = None
    if not_after:
        try:
            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = int((exp_dt - datetime.now(timezone.utc)).total_seconds() // 86400)
        except Exception:
            pass
    issuer = dict(x[0] for x in (cert.get("issuer") or ()) if x)
    subject = dict(x[0] for x in (cert.get("subject") or ()) if x)
    sans = [v for k, v in (cert.get("subjectAltName") or ()) if k == "DNS"][:20]

    score = 100
    issues = []
    if tls_ver not in ("TLSv1.3", "TLSv1.2"):
        score -= 35
        issues.append(f"Deprecated protocol: {tls_ver}")
    elif tls_ver == "TLSv1.2":
        score -= 5
    if days_left is not None:
        if days_left < 0:
            score -= 60
            issues.append("Certificate expired")
        elif days_left < 14:
            score -= 25
            issues.append(f"Certificate expires in {days_left} days")
        elif days_left < 30:
            score -= 10
            issues.append(f"Certificate expires soon ({days_left} days)")
    grade = "A+" if score >= 98 else "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "F"
    return {
        "ok": True,
        "checked_at": _utc_now(),
        "host": h,
        "port": p,
        "handshake_ms": ms,
        "tls_version": tls_ver,
        "cipher": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else None,
        "subject_cn": subject.get("commonName"),
        "issuer_org": issuer.get("organizationName") or issuer.get("commonName"),
        "not_before": not_before,
        "not_after": not_after,
        "days_until_expiry": days_left,
        "san_count": len(sans),
        "sans": sans,
        "score": max(0, score),
        "grade": grade,
        "issues": issues,
    }


# ---------------------------------------------------------------------------
# 5. Live PyPI / npm Package Intelligence (/v1/agent/package-intel)
# ---------------------------------------------------------------------------
def run_package_intel(ecosystem: str = "pypi", name: str = "requests") -> dict:
    eco = str(ecosystem or "pypi").strip().lower()
    pkg = re.sub(r"[^a-zA-Z0-9._@/\-]", "", str(name or "requests").strip())
    if not pkg:
        return {"ok": False, "error": "Package name required"}

    if eco == "npm":
        st, d = _http_json(f"https://registry.npmjs.org/{urllib.parse.quote(pkg, safe='@/')}", timeout=8.0)
        if st != 200 or not isinstance(d, dict) or not d.get("name"):
            return {"ok": False, "error": f"npm package '{pkg}' not found (HTTP {st})"}
        dist = d.get("dist-tags") or {}
        latest = dist.get("latest")
        ver_info = (d.get("versions") or {}).get(latest) or {}
        times = d.get("time") or {}
        return {
            "ok": True,
            "checked_at": _utc_now(),
            "ecosystem": "npm",
            "name": d.get("name"),
            "latest_version": latest,
            "latest_published_at": times.get(latest),
            "license": d.get("license") or ver_info.get("license"),
            "description": str(d.get("description") or "")[:240],
            "maintainers_count": len(d.get("maintainers") or []),
            "dependencies_count": len(ver_info.get("dependencies") or {}),
            "deprecated": bool(ver_info.get("deprecated")),
            "total_versions": len(d.get("versions") or {}),
        }

    st, d = _http_json(f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/json", timeout=8.0)
    if st != 200 or not isinstance(d, dict) or not isinstance(d.get("info"), dict):
        return {"ok": False, "error": f"PyPI package '{pkg}' not found (HTTP {st})"}
    info = d["info"]
    latest = info.get("version")
    files = (d.get("releases") or {}).get(latest) or []
    rel_date = files[0].get("upload_time_iso_8601") if files and isinstance(files[0], dict) else None
    return {
        "ok": True,
        "checked_at": _utc_now(),
        "ecosystem": "pypi",
        "name": info.get("name"),
        "latest_version": latest,
        "latest_published_at": rel_date,
        "license": (info.get("license") or info.get("license_expression") or "")[:80],
        "requires_python": info.get("requires_python"),
        "summary": str(info.get("summary") or "")[:240],
        "dependencies_count": len(info.get("requires_dist") or []),
        "yanked": bool(info.get("yanked")),
        "total_versions": len(d.get("releases") or {}),
        "project_url": info.get("project_url"),
    }


# ---------------------------------------------------------------------------
# 6. Live Hacker News Tech & AI Pulse (/v1/agent/hackernews-pulse)
# ---------------------------------------------------------------------------
def run_hackernews_pulse(query: str = "", limit: int = 10) -> dict:
    lim = max(1, min(20, int(limit or 10)))
    q = str(query or "").strip().lower()
    now = time.time()
    cached = _CACHE.get("hn_top_stories")
    if cached and (now - cached[0]) < 120:
        stories = cached[1]
    else:
        st, ids = _http_json("https://hacker-news.firebaseio.com/v0/topstories.json", timeout=8.0)
        if st != 200 or not isinstance(ids, list):
            return {"ok": False, "error": "Hacker News API temporarily unavailable"}
        top_ids = ids[:25]
        stories = []
        with ThreadPoolExecutor(max_workers=10) as ex:
            futs = [ex.submit(_http_json, f"https://hacker-news.firebaseio.com/v0/item/{i}.json", 6.0) for i in top_ids]
            for f in futs:
                try:
                    s_code, item = f.result(timeout=7.0)
                    if s_code == 200 and isinstance(item, dict) and item.get("title"):
                        stories.append({
                            "id": item.get("id"),
                            "title": item.get("title"),
                            "url": item.get("url") or f"https://news.ycombinator.com/item?id={item.get('id')}",
                            "score": int(item.get("score") or 0),
                            "comments": int(item.get("descendants") or 0),
                            "by": item.get("by"),
                        })
                except Exception:
                    pass
        _CACHE["hn_top_stories"] = (now, stories)

    filtered = [s for s in stories if (not q or q in s["title"].lower())]
    return {
        "ok": True,
        "checked_at": _utc_now(),
        "source": "hackernews-firebase-live",
        "query": q or None,
        "count": len(filtered[:lim]),
        "stories": filtered[:lim],
    }


# ---------------------------------------------------------------------------
# 7. Live ENS & EVM Identity Resolver (/v1/agent/ens-resolve)
# ---------------------------------------------------------------------------
def run_ens_resolve(name: str = "vitalik.eth") -> dict:
    target = str(name or "vitalik.eth").strip()
    if not target:
        return {"ok": False, "error": "ENS name (e.g. vitalik.eth) or 0x address required"}
    st, d = _http_json(f"https://api.ensideas.com/ens/resolve/{urllib.parse.quote(target)}", timeout=8.0)
    if st != 200 or not isinstance(d, dict):
        return {"ok": False, "error": f"ENS resolution failed for '{target}' (HTTP {st})"}
    addr = d.get("address")
    is_contract = None
    eth_bal = None
    if addr and re.match(r"^0x[a-fA-F0-9]{40}$", str(addr)):
        st_c, rc = _http_json(
            "https://ethereum-rpc.publicnode.com",
            timeout=6.0,
            payload={"jsonrpc": "2.0", "id": 1, "method": "eth_getCode", "params": [addr, "latest"]},
        )
        if st_c == 200 and isinstance(rc, dict) and rc.get("result"):
            is_contract = str(rc["result"]) not in ("0x", "0x0")
        st_b, rb = _http_json(
            "https://ethereum-rpc.publicnode.com",
            timeout=6.0,
            payload={"jsonrpc": "2.0", "id": 2, "method": "eth_getBalance", "params": [addr, "latest"]},
        )
        if st_b == 200 and isinstance(rb, dict) and rb.get("result"):
            eth_bal = round(int(str(rb["result"]), 16) / 1e18, 6)
    return {
        "ok": True,
        "checked_at": _utc_now(),
        "source": "ens-ethereum-rpc-live",
        "query": target,
        "address": addr,
        "name": d.get("name"),
        "display_name": d.get("displayName"),
        "avatar": d.get("avatar"),
        "is_contract_eth": is_contract,
        "eth_balance": eth_bal,
    }


# ---------------------------------------------------------------------------
# 8. Live SEC EDGAR Company Filings (/v1/agent/sec-edgar-search)
# ---------------------------------------------------------------------------
def run_sec_edgar_search(ticker: str = "NVDA", limit: int = 8) -> dict:
    tk = re.sub(r"[^A-Z0-9.\-]", "", str(ticker or "NVDA").upper())[:10] or "NVDA"
    lim = max(1, min(20, int(limit or 8)))
    sec_hdrs = {"User-Agent": "AgentCoreResearch/1.0 (muhsaljohn@gmail.com)"}

    now = time.time()
    cached = _CACHE.get("sec_tickers")
    if cached and (now - cached[0]) < 3600:
        tmap = cached[1]
    else:
        st, raw = _http_json("https://www.sec.gov/files/company_tickers.json", timeout=10.0, headers=sec_hdrs)
        if st != 200 or not isinstance(raw, dict):
            return {"ok": False, "error": f"SEC EDGAR ticker map unavailable (HTTP {st})"}
        tmap = {str(v.get("ticker") or "").upper(): v for v in raw.values() if isinstance(v, dict)}
        _CACHE["sec_tickers"] = (now, tmap)

    entry = tmap.get(tk)
    if not entry:
        return {"ok": False, "error": f"Ticker '{tk}' not found in SEC EDGAR"}
    cik = str(int(entry["cik_str"])).zfill(10)
    st_f, sub = _http_json(f"https://data.sec.gov/submissions/CIK{cik}.json", timeout=10.0, headers=sec_hdrs)
    if st_f != 200 or not isinstance(sub, dict):
        return {"ok": False, "error": f"SEC filings unavailable for CIK {cik} (HTTP {st_f})"}

    recent = (sub.get("filings") or {}).get("recent") or {}
    forms = recent.get("form") or []
    dates = recent.get("filingDate") or []
    accs = recent.get("accessionNumber") or []
    docs = recent.get("primaryDocument") or []
    filings = []
    for form, dt, acc, doc in zip(forms, dates, accs, docs):
        if form in ("10-K", "10-Q", "8-K", "DEF 14A", "20-F", "6-K", "S-1"):
            acc_nodash = str(acc).replace("-", "")
            filings.append({
                "form": form,
                "filing_date": dt,
                "accession": acc,
                "url": f"https://www.sec.gov/Archives/edgar/data/{int(cik)}/{acc_nodash}/{doc}",
            })
            if len(filings) >= lim:
                break

    return {
        "ok": True,
        "checked_at": _utc_now(),
        "source": "sec-edgar-official-live",
        "ticker": tk,
        "cik": cik,
        "company_name": sub.get("name") or entry.get("title"),
        "sic_description": sub.get("sicDescription"),
        "exchanges": sub.get("exchanges"),
        "filings_count": len(filings),
        "filings": filings,
    }
