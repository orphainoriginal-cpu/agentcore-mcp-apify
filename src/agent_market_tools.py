#!/usr/bin/env python3
"""
agent_market_tools.py - High-Demand Live Market, DNS, DeFi, Polymarket, Weather & Gas x402 Tools
------------------------------------------------------------------------------------------------
Zero-dependency Python 3.9+ stdlib module powering AgentCore's highest-demand Base USDC x402 APIs:
  1. run_dns_hygiene(domain)          - DNS A/AAAA/MX/NS/TXT/CAA + SPF/DMARC/DKIM/MTA-STS (Grade A-F)
  2. run_defi_yields(...)             - Live DeFiLlama pools APY / TVL / IL-risk filter (5m cache)
  3. run_polymarket_intel(...)        - Live Polymarket Gamma API odds, 24h volume & liquidity (2m cache)
  4. run_weather_air(...)             - Live global Open-Meteo weather forecast + Air Quality (AQI/PM2.5/UV)
  5. run_gas_oracle()                 - Live 6-chain EVM gas prices + spot prices + tx cost in USD
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
import re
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
UA = "AgentCoreMarketTools/1.0 (+https://agent-core-m4wc52nfaq-ey.a.run.app/offer)"

_CACHE: dict[str, tuple[float, object]] = {}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _http_json(url: str, timeout: float = 10.0, payload: dict | None = None) -> tuple[int, object]:
    headers = {"User-Agent": UA, "Accept": "application/json"}
    data = None
    method = "GET"
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
        method = "POST"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        return exc.code, {"error": exc.read().decode("utf-8", "replace")[:200]}
    except Exception as exc:
        return 0, {"error": str(exc)[:180]}


def _doh(name: str, rtype: str) -> list[str]:
    url = f"https://dns.google/resolve?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rtype)}"
    st, data = _http_json(url, timeout=6.0)
    if st != 200 or not isinstance(data, dict):
        return []
    out = []
    for ans in data.get("Answer") or []:
        val = str(ans.get("data") or "").strip()
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1].replace('" "', "")
        if val:
            out.append(val)
    return out


# ---------------------------------------------------------------------------
# 1. DNS & Email Security Hygiene (/v1/agent/dns-hygiene)
# ---------------------------------------------------------------------------
def run_dns_hygiene(domain: str) -> dict:
    raw = str(domain or "").strip().lower()
    raw = re.sub(r"^https?://", "", raw).split("/", 1)[0].split(":", 1)[0].strip(".")
    if raw.startswith("www."):
        raw = raw[4:]
    if not raw or "." not in raw or not re.match(r"^[a-z0-9.-]{3,253}$", raw):
        return {"ok": False, "error": "Valid domain name required (e.g. cloudflare.com)"}

    dkim_selectors = ("default", "google", "selector1", "selector2", "k1", "s1", "mail")
    queries = [
        ("A", raw, "A"),
        ("AAAA", raw, "AAAA"),
        ("MX", raw, "MX"),
        ("NS", raw, "NS"),
        ("TXT", raw, "TXT"),
        ("CAA", raw, "CAA"),
        ("DMARC", f"_dmarc.{raw}", "TXT"),
        ("MTA_STS", f"_mta-sts.{raw}", "TXT"),
        ("TLS_RPT", f"_smtp._tls.{raw}", "TXT"),
    ] + [(f"DKIM:{sel}", f"{sel}._domainkey.{raw}", "TXT") for sel in dkim_selectors]

    results: dict[str, list[str]] = {}
    with ThreadPoolExecutor(max_workers=10) as ex:
        futs = {key: ex.submit(_doh, qname, qtype) for key, qname, qtype in queries}
        for key, fut in futs.items():
            try:
                results[key] = fut.result(timeout=8.0)
            except Exception:
                results[key] = []

    txt_recs = results.get("TXT", [])
    spf_recs = [t for t in txt_recs if t.lower().startswith("v=spf1")]
    spf_raw = spf_recs[0] if spf_recs else None
    spf_all = None
    spf_lookups = 0
    if spf_raw:
        m = re.search(r"([+\-~?])all\b", spf_raw.lower())
        spf_all = m.group(0) if m else "missing"
        spf_lookups = len(re.findall(r"\b(?:include:|a\b|mx\b|ptr\b|exists:|redirect=)", spf_raw.lower()))

    dmarc_recs = [t for t in results.get("DMARC", []) if "v=dmarc1" in t.lower()]
    dmarc_raw = dmarc_recs[0] if dmarc_recs else None
    dmarc_policy = None
    if dmarc_raw:
        mp = re.search(r"\bp=([a-z]+)", dmarc_raw.lower())
        dmarc_policy = mp.group(1) if mp else "unknown"

    dkim_found = {
        sel: results[f"DKIM:{sel}"][0][:120]
        for sel in dkim_selectors
        if results.get(f"DKIM:{sel}") and any("v=dkim1" in r.lower() or "p=" in r.lower() for r in results[f"DKIM:{sel}"])
    }

    score = 100
    issues = []
    if not results.get("A") and not results.get("AAAA"):
        score -= 20
        issues.append("No A or AAAA records resolved")
    if not results.get("MX"):
        score -= 10
        issues.append("No MX mail records published")
    if not spf_raw:
        score -= 22
        issues.append("Missing SPF TXT record (v=spf1)")
    else:
        if len(spf_recs) > 1:
            score -= 8
            issues.append(f"Multiple SPF records ({len(spf_recs)}) violate RFC 7208")
        if spf_all in ("+all", "?all", "missing"):
            score -= 12
            issues.append(f"Weak SPF qualifier ({spf_all}); recommend ~all or -all")
        if spf_lookups > 10:
            score -= 10
            issues.append(f"SPF DNS lookup estimate ({spf_lookups}) exceeds RFC 7208 limit of 10")
    if not dmarc_raw:
        score -= 25
        issues.append(f"Missing DMARC record at _dmarc.{raw}")
    elif dmarc_policy == "none":
        score -= 8
        issues.append("DMARC policy is p=none (monitoring only, not enforcing quarantine/reject)")
    if not dkim_found:
        score -= 8
        issues.append("No DKIM key detected under common selectors")
    if not results.get("CAA"):
        score -= 5
        issues.append("No CAA certificate authority restriction records")
    if not results.get("MTA_STS"):
        score -= 4
        issues.append("No MTA-STS policy record (_mta-sts)")

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 78 else "C" if score >= 62 else "D" if score >= 45 else "F"

    return {
        "ok": True,
        "checked_at": _utc_now(),
        "domain": raw,
        "score": score,
        "mail_grade": grade,
        "records": {
            "A": results.get("A", []),
            "AAAA": results.get("AAAA", []),
            "MX": results.get("MX", []),
            "NS": results.get("NS", []),
            "CAA": results.get("CAA", []),
            "TXT_count": len(txt_recs),
        },
        "spf": {
            "present": bool(spf_raw),
            "record": spf_raw,
            "all_qualifier": spf_all,
            "lookup_estimate": spf_lookups,
            "exceeds_10_lookups": spf_lookups > 10,
        },
        "dmarc": {
            "present": bool(dmarc_raw),
            "policy": dmarc_policy,
            "record": dmarc_raw,
        },
        "dkim": {
            "common_selectors_found": list(dkim_found.keys()),
            "count": len(dkim_found),
        },
        "mta_sts": bool(results.get("MTA_STS")),
        "tls_rpt": bool(results.get("TLS_RPT")),
        "issues": issues,
    }


# ---------------------------------------------------------------------------
# 2. Live DeFiLlama Yields (/v1/agent/defi-yields)
# ---------------------------------------------------------------------------
def run_defi_yields(chain: str = "", symbol: str = "", stablecoin_only: bool = False, min_tvl: float = 1_000_000.0, limit: int = 15) -> dict:
    now = time.time()
    cached = _CACHE.get("defillama_pools")
    if cached and (now - cached[0]) < 300:
        pools = cached[1]
    else:
        st, data = _http_json("https://yields.llama.fi/pools", timeout=14.0)
        if st != 200 or not isinstance(data, dict) or not isinstance(data.get("data"), list):
            return {"ok": False, "error": "DeFiLlama yields feed temporarily unavailable"}
        pools = data["data"]
        _CACHE["defillama_pools"] = (now, pools)

    ch_filter = str(chain or "").strip().lower()
    sym_filter = str(symbol or "").strip().lower()
    try:
        min_tvl_f = max(0.0, float(min_tvl))
    except Exception:
        min_tvl_f = 1_000_000.0
    lim = max(1, min(50, int(limit or 15)))

    matched = []
    for p in pools:
        if not isinstance(p, dict):
            continue
        tvl = float(p.get("tvlUsd") or 0.0)
        apy = p.get("apy")
        if apy is None or tvl < min_tvl_f:
            continue
        if ch_filter and str(p.get("chain") or "").lower() != ch_filter:
            continue
        if sym_filter and sym_filter not in str(p.get("symbol") or "").lower():
            continue
        if stablecoin_only and not p.get("stablecoin"):
            continue
        if float(apy) > 5000.0:
            continue  # filter outlier dust noise
        matched.append({
            "pool": p.get("pool"),
            "chain": p.get("chain"),
            "project": p.get("project"),
            "symbol": p.get("symbol"),
            "tvl_usd": round(tvl, 2),
            "apy_total": round(float(apy), 3),
            "apy_base": round(float(p.get("apyBase") or 0.0), 3),
            "apy_reward": round(float(p.get("apyReward") or 0.0), 3),
            "apy_7d_delta": round(float(p.get("apyPct7D") or 0.0), 3) if p.get("apyPct7D") is not None else None,
            "stablecoin": bool(p.get("stablecoin")),
            "il_risk": p.get("ilRisk"),
            "exposure": p.get("exposure"),
        })

    matched.sort(key=lambda x: x["apy_total"], reverse=True)
    return {
        "ok": True,
        "checked_at": _utc_now(),
        "source": "defillama-yields-live",
        "filters": {"chain": ch_filter or "all", "symbol": sym_filter or "all", "stablecoin_only": bool(stablecoin_only), "min_tvl_usd": min_tvl_f},
        "total_matching_pools": len(matched),
        "pools": matched[:lim],
    }


# ---------------------------------------------------------------------------
# 3. Live Polymarket Prediction Market Intel (/v1/agent/polymarket-intel)
# ---------------------------------------------------------------------------
def run_polymarket_intel(query: str = "", limit: int = 10) -> dict:
    now = time.time()
    cached = _CACHE.get("polymarket_events")
    if cached and (now - cached[0]) < 120:
        events = cached[1]
    else:
        st, data = _http_json(
            "https://gamma-api.polymarket.com/events?closed=false&active=true&order=volume24hr&ascending=false&limit=50",
            timeout=12.0,
        )
        if st != 200 or not isinstance(data, list):
            return {"ok": False, "error": "Polymarket Gamma API temporarily unavailable"}
        events = data
        _CACHE["polymarket_events"] = (now, events)

    q = str(query or "").strip().lower()
    lim = max(1, min(30, int(limit or 10)))
    out = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        title = str(ev.get("title") or "")
        desc = str(ev.get("description") or "")
        slug = str(ev.get("slug") or "")
        if q and q not in title.lower() and q not in desc.lower() and q not in slug.lower():
            continue
        markets_out = []
        for m in (ev.get("markets") or [])[:4]:
            if not isinstance(m, dict):
                continue
            outcomes = m.get("outcomes")
            prices = m.get("outcomePrices")
            if isinstance(outcomes, str):
                try:
                    outcomes = json.loads(outcomes)
                except Exception:
                    outcomes = []
            if isinstance(prices, str):
                try:
                    prices = json.loads(prices)
                except Exception:
                    prices = []
            probs = {}
            if isinstance(outcomes, list) and isinstance(prices, list):
                for o, pr in zip(outcomes, prices):
                    try:
                        probs[str(o)] = round(float(pr), 4)
                    except Exception:
                        pass
            markets_out.append({
                "question": m.get("question"),
                "probabilities": probs,
                "volume_24h_usd": round(float(m.get("volume24hr") or 0.0), 2),
                "liquidity_usd": round(float(m.get("liquidityNum") or m.get("liquidity") or 0.0), 2),
            })
        out.append({
            "id": ev.get("id"),
            "title": title,
            "slug": slug,
            "url": f"https://polymarket.com/event/{slug}" if slug else None,
            "volume_24h_usd": round(float(ev.get("volume24hr") or 0.0), 2),
            "total_volume_usd": round(float(ev.get("volume") or 0.0), 2),
            "liquidity_usd": round(float(ev.get("liquidity") or 0.0), 2),
            "end_date": ev.get("endDate"),
            "markets": markets_out,
        })
        if len(out) >= lim:
            break

    return {
        "ok": True,
        "checked_at": _utc_now(),
        "source": "polymarket-gamma-live",
        "query": q or None,
        "count": len(out),
        "events": out,
    }


# ---------------------------------------------------------------------------
# 4. Live Global Weather & Air Quality (/v1/agent/weather-air)
# ---------------------------------------------------------------------------
def run_weather_air(location: str = "Berlin", lat: str | float | None = None, lon: str | float | None = None) -> dict:
    resolved_name = str(location or "Berlin").strip() or "Berlin"
    country = None
    try:
        lat_f = float(lat) if lat not in (None, "") else None
        lon_f = float(lon) if lon not in (None, "") else None
    except Exception:
        lat_f, lon_f = None, None

    if lat_f is None or lon_f is None:
        geo_url = f"https://geocoding-api.open-meteo.com/v1/search?name={urllib.parse.quote(resolved_name)}&count=1&language=en&format=json"
        st_g, gdata = _http_json(geo_url, timeout=8.0)
        results = (gdata.get("results") if isinstance(gdata, dict) else None) or []
        if st_g != 200 or not results:
            return {"ok": False, "error": f"Location '{resolved_name}' could not be geocoded"}
        r0 = results[0]
        lat_f = float(r0["latitude"])
        lon_f = float(r0["longitude"])
        resolved_name = r0.get("name") or resolved_name
        country = r0.get("country")

    w_url = (
        f"https://api.open-meteo.com/v1/forecast?latitude={lat_f:.4f}&longitude={lon_f:.4f}"
        "&current=temperature_2m,relative_humidity_2m,apparent_temperature,precipitation,wind_speed_10m,weather_code"
        "&daily=temperature_2m_max,temperature_2m_min,precipitation_probability_max&forecast_days=3&timezone=UTC"
    )
    aq_url = (
        f"https://air-quality-api.open-meteo.com/v1/air-quality?latitude={lat_f:.4f}&longitude={lon_f:.4f}"
        "&current=european_aqi,us_aqi,pm10,pm2_5,nitrogen_dioxide,ozone,uv_index&timezone=UTC"
    )
    with ThreadPoolExecutor(max_workers=2) as ex:
        fw = ex.submit(_http_json, w_url, 8.0)
        fa = ex.submit(_http_json, aq_url, 8.0)
        st_w, wdata = fw.result()
        st_a, adata = fa.result()

    if st_w != 200 or not isinstance(wdata, dict):
        return {"ok": False, "error": "Weather upstream unavailable"}

    return {
        "ok": True,
        "checked_at": _utc_now(),
        "source": "open-meteo-live",
        "location": {"name": resolved_name, "country": country, "latitude": round(lat_f, 4), "longitude": round(lon_f, 4)},
        "current_weather": wdata.get("current") or {},
        "forecast_3d": wdata.get("daily") or {},
        "air_quality": (adata.get("current") if st_a == 200 and isinstance(adata, dict) else {}),
    }


# ---------------------------------------------------------------------------
# 5. Live Multi-Chain EVM Gas & Spot Price Oracle (/v1/agent/gas-oracle)
# ---------------------------------------------------------------------------
_EVM_GAS_RPCS = {
    "base": ("https://mainnet.base.org", "ETH"),
    "ethereum": ("https://ethereum-rpc.publicnode.com", "ETH"),
    "arbitrum": ("https://arb1.arbitrum.io/rpc", "ETH"),
    "optimism": ("https://mainnet.optimism.io", "ETH"),
    "polygon": ("https://polygon-bor-rpc.publicnode.com", "POL"),
    "bsc": ("https://bsc-dataseed.binance.org", "BNB"),
}


def _query_chain_gas(name: str, rpc_url: str, native_sym: str) -> tuple[str, dict]:
    t0 = time.time()
    st_g, rg = _http_json(rpc_url, timeout=6.0, payload={"jsonrpc": "2.0", "id": 1, "method": "eth_gasPrice", "params": []})
    st_b, rb = _http_json(rpc_url, timeout=6.0, payload={"jsonrpc": "2.0", "id": 2, "method": "eth_blockNumber", "params": []})
    ms = int((time.time() - t0) * 1000)
    if st_g != 200 or not isinstance(rg, dict) or not rg.get("result"):
        return name, {"ok": False, "native_symbol": native_sym, "latency_ms": ms}
    wei = int(str(rg["result"]), 16)
    gwei = wei / 1e9
    blk = int(str(rb["result"]), 16) if (st_b == 200 and isinstance(rb, dict) and rb.get("result")) else None
    return name, {
        "ok": True,
        "native_symbol": native_sym,
        "gas_price_wei": wei,
        "gas_price_gwei": round(gwei, 6),
        "block_number": blk,
        "latency_ms": ms,
    }


def _fetch_spot_usd(sym: str) -> tuple[str, float | None]:
    pair_map = {"ETH": "ETH-USD", "BTC": "BTC-USD", "SOL": "SOL-USD", "POL": "POL-USD"}
    if sym in pair_map:
        st, d = _http_json(f"https://api.coinbase.com/v2/prices/{pair_map[sym]}/spot", timeout=5.0)
        if st == 200 and isinstance(d, dict):
            amt = (d.get("data") or {}).get("amount")
            if amt:
                return sym, round(float(amt), 4)
    st, d = _http_json(f"https://api.binance.com/api/v3/ticker/price?symbol={sym}USDT", timeout=5.0)
    if st == 200 and isinstance(d, dict) and d.get("price"):
        return sym, round(float(d["price"]), 4)
    return sym, None


def run_gas_oracle() -> dict:
    chains: dict[str, dict] = {}
    spots: dict[str, float | None] = {}
    with ThreadPoolExecutor(max_workers=10) as ex:
        cfuts = [ex.submit(_query_chain_gas, n, u, s) for n, (u, s) in _EVM_GAS_RPCS.items()]
        sfuts = [ex.submit(_fetch_spot_usd, sym) for sym in ("ETH", "BTC", "SOL", "BNB", "POL")]
        for f in cfuts:
            try:
                k, v = f.result(timeout=8.0)
                chains[k] = v
            except Exception:
                pass
        for f in sfuts:
            try:
                k, v = f.result(timeout=7.0)
                spots[k] = v
            except Exception:
                pass

    for cname, info in chains.items():
        if info.get("ok"):
            px = spots.get(info["native_symbol"])
            if px:
                eth_cost_erc20 = (info["gas_price_wei"] * 65_000) / 1e18
                eth_cost_swap = (info["gas_price_wei"] * 150_000) / 1e18
                info["erc20_transfer_usd"] = round(eth_cost_erc20 * px, 6)
                info["dex_swap_usd"] = round(eth_cost_swap * px, 6)

    cheapest = sorted(
        [(k, v["erc20_transfer_usd"]) for k, v in chains.items() if v.get("ok") and v.get("erc20_transfer_usd") is not None],
        key=lambda x: x[1],
    )
    return {
        "ok": True,
        "checked_at": _utc_now(),
        "source": "public-evm-rpc-live",
        "spot_prices_usd": spots,
        "cheapest_erc20_chain": cheapest[0][0] if cheapest else None,
        "chains": chains,
    }
