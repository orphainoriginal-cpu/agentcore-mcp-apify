#!/usr/bin/env python3
"""
AgentCore Apify Standby MCP Server v1.3.0 (35 Live Tools · Pay-Per-Event)
-------------------------------------------------------------------------
Exposes all 35 AgentCore intelligence, compliance, Solana/Web3, DeFi, market data,
developer security, and All-in-One composite dossier tools over Streamable
HTTP MCP (`/mcp`) with Apify Pay-Per-Event billing (`Actor.charge`).
"""

from __future__ import annotations

import ast
import asyncio
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from aiohttp import web

_SRC_DIR = str(Path(__file__).resolve().parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from agent_web_tools import run_web_extract, run_site_audit
from agent_verify_tools import run_bfsg_audit, run_email_verify, run_token_check, run_ip_intel
from agent_market_tools import (
    run_dns_hygiene,
    run_defi_yields,
    run_polymarket_intel,
    run_weather_air,
    run_gas_oracle,
)
from agent_parallel_tools import (
    run_crypto_ohlc,
    run_fx_rates,
    run_github_repo_intel,
    run_ssl_cert_audit,
    run_package_intel,
    run_hackernews_pulse,
    run_ens_resolve,
    run_sec_edgar_search,
)
from agent_dossier_tools import (
    run_full_domain_dossier,
    run_full_token_dossier,
    run_full_company_dossier,
    run_full_wallet_dossier,
)
from agent_solana_tools import (
    run_solana_wallet_intel,
    run_solana_token_intel,
    run_solana_fee_oracle,
    run_base_token_trending,
    run_full_solana_dossier,
)

try:
    from apify import Actor
except ImportError:
    Actor = None


AGENTCORE_URL = os.environ.get("AGENTCORE_URL", "https://agent-core-m4wc52nfaq-ey.a.run.app").rstrip("/")

EVM_RPCS = {
    "base": ("https://mainnet.base.org", "ETH", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
    "ethereum": ("https://ethereum-rpc.publicnode.com", "ETH", "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
    "arbitrum": ("https://arb1.arbitrum.io/rpc", "ETH", "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"),
    "optimism": ("https://mainnet.optimism.io", "ETH", "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"),
    "polygon": ("https://polygon-bor-rpc.publicnode.com", "POL", "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"),
    "avalanche": ("https://api.avax.network/ext/bc/C/rpc", "AVAX", "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E"),
    "bsc": ("https://bsc-rpc.publicnode.com", "BNB", "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d"),
    "linea": ("https://rpc.linea.build", "ETH", "0x176211869cA2b568f2A7D4EE941E073a821EE1ff"),
}

SECRET_PATTERNS = (
    ("OpenAI/API Key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
)


def _http_json(url: str, method: str = "GET", body: dict | None = None, headers: dict | None = None, timeout: int = 10) -> dict | list:
    hdrs = {"User-Agent": "agentcore-apify-mcp/1.2", "Accept": "application/json", **(headers or {})}
    raw = None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=raw, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "ignore"))


def run_wallet_intel(wallet: str) -> dict:
    w = (wallet or "").strip()
    if not re.match(r"^0x[a-fA-F0-9]{40}$", w):
        return {"ok": False, "error": "Valid 0x EVM address required."}
    chains = []
    for net, (rpc_url, sym, usdc_addr) in EVM_RPCS.items():
        try:
            bal_res = _http_json(rpc_url, "POST", {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [w, "latest"]}, timeout=6)
            tok_res = _http_json(rpc_url, "POST", {"jsonrpc": "2.0", "id": 2, "method": "eth_call", "params": [{"to": usdc_addr, "data": "0x70a08231" + "0" * 24 + w[2:].lower()}, "latest"]}, timeout=6)
            native = int(bal_res.get("result") or "0x0", 16) / 1e18
            decimals = 18 if net == "bsc" else 6
            usdc = int(tok_res.get("result") or "0x0", 16) / (10 ** decimals)
            chains.append({"network": net, "native_symbol": sym, "native_balance": round(native, 8), "usdc_balance": round(usdc, 6), "ok": True})
        except Exception as exc:
            chains.append({"network": net, "ok": False, "error": str(exc)})
    return {"ok": True, "wallet": w, "chains": chains}


def run_quant_feed(lot_usd: float = 100.0) -> dict:
    quotes = {}
    for pair, url, getter in (
        ("binance", "https://api.binance.com/api/v3/ticker/bookTicker?symbol=BNBUSDT", lambda d: (float(d["bidPrice"]), float(d["askPrice"]))),
        ("coinbase", "https://api.exchange.coinbase.com/products/ETH-USD/ticker", lambda d: (float(d["bid"]), float(d["ask"]))),
        ("kraken_eth", "https://api.kraken.com/0/public/Ticker?pair=ETHUSD", lambda d: (float(next(iter(d["result"].values()))["b"][0]), float(next(iter(d["result"].values()))["a"][0]))),
    ):
        try:
            bid, ask = getter(_http_json(url, timeout=6))
            quotes[pair] = {"bid": bid, "ask": ask}
        except Exception:
            pass
    spread_bps = None
    if "coinbase" in quotes and "kraken_eth" in quotes:
        cb, kr = quotes["coinbase"], quotes["kraken_eth"]
        long_kr = ((cb["bid"] - kr["ask"]) / kr["ask"]) * 10_000.0
        long_cb = ((kr["bid"] - cb["ask"]) / cb["ask"]) * 10_000.0
        spread_bps = round(max(long_kr, long_cb), 2)
    return {"ok": True, "lot_usd": lot_usd, "eth_cross_spread_bps": spread_bps, "quotes": quotes}


def run_bounty_feed(topic: str = "bounty") -> dict:
    gh_items = []
    try:
        q = urllib.parse.quote(f'label:"{topic}" state:open is:issue no:assignee ("USDC" OR "USD" OR "$")')
        data = _http_json(f"https://api.github.com/search/issues?q={q}&sort=updated&order=desc&per_page=8", timeout=8)
        for it in data.get("items", []):
            gh_items.append({"source": "github", "title": (it.get("title") or "")[:120], "comments": it.get("comments", 0), "url": it.get("html_url")})
    except Exception:
        pass
    st_items = []
    try:
        raw = _http_json("https://superteam.fun/api/listings/?take=20&status=open", timeout=8)
        for s in raw if isinstance(raw, list) else []:
            if s.get("slug"):
                st_items.append({
                    "source": "superteam",
                    "agent_access": s.get("agentAccess"),
                    "reward_usd": float(s.get("rewardAmount") or 0),
                    "token": s.get("token"),
                    "title": (s.get("title") or "")[:120],
                    "url": f"https://superteam.fun/earn/listing/{s['slug']}",
                })
    except Exception:
        pass
    return {"ok": True, "github_items": gh_items[:6], "superteam_items": st_items[:6]}


def run_web_intel(query: str) -> dict:
    q = (query or "").strip()
    if not q:
        return {"ok": False, "error": "query parameter is required"}
    hits = []
    try:
        ddg = _http_json(f"https://api.duckduckgo.com/?q={urllib.parse.quote(q)}&format=json&no_html=1&skip_disambig=1", timeout=6)
        if ddg.get("AbstractText"):
            hits.append({"source": "DuckDuckGo", "title": ddg.get("Heading", q), "snippet": ddg["AbstractText"][:500], "url": ddg.get("AbstractURL", "")})
    except Exception:
        pass
    try:
        wiki = _http_json(f"https://en.wikipedia.org/w/api.php?action=opensearch&search={urllib.parse.quote(q)}&limit=3&format=json", timeout=6)
        if isinstance(wiki, list) and len(wiki) >= 4:
            for i in range(min(len(wiki[1]), 3)):
                hits.append({"source": "Wikipedia", "title": wiki[1][i], "snippet": wiki[2][i], "url": wiki[3][i]})
    except Exception:
        pass
    return {"ok": True, "query": q, "results": hits}


def run_code_audit(code: str, language: str = "python") -> dict:
    src = code or ""
    findings = []
    for label, pat in SECRET_PATTERNS:
        if pat.search(src):
            findings.append({"severity": "high", "rule": label, "message": f"Potential {label} detected in snippet"})
    for risky in ("eval(", "exec(", "shell=True", "pickle.loads"):
        if risky in src:
            findings.append({"severity": "medium", "rule": f"risky_{risky}", "message": f"Avoid unsafe pattern `{risky}`"})
    syntax_ok = True
    if language.lower().startswith("py") and src.strip():
        try:
            ast.parse(src)
        except SyntaxError as exc:
            syntax_ok = False
            findings.append({"severity": "error", "rule": "python_syntax", "message": f"Line {exc.lineno}: {exc.msg}"})
    return {"ok": True, "syntax_ok": syntax_ok, "risk_count": len(findings), "findings": findings}


def run_summarize(url: str = "", text: str = "", max_bullets: int = 6) -> dict:
    raw_text = (text or "").strip()
    meta = {}
    if url and not raw_text:
        ext = run_web_extract(url, max_chars=8000)
        if not ext.get("ok"):
            return ext
        raw_text = str(ext.get("markdown") or ext.get("text") or "")
        meta = {"url": ext.get("url") or url, "title": ext.get("title") or ""}
    if not raw_text:
        return {"ok": False, "error": "Provide either url or text."}
    lines = [ln.strip(" -#*>") for ln in raw_text.splitlines() if len(ln.strip()) >= 40]
    bullets = []
    seen = set()
    for ln in lines:
        norm = ln.lower()[:80]
        if norm not in seen:
            seen.add(norm)
            bullets.append(ln[:280])
        if len(bullets) >= max(1, min(int(max_bullets or 6), 12)):
            break
    return {"ok": True, **meta, "summary_bullets": bullets, "char_count": len(raw_text)}


async def _charge_event(event_name: str, count: int = 1) -> None:
    if Actor is not None and os.environ.get("APIFY_IS_AT_HOME"):
        await Actor.charge(event_name=event_name, count=max(1, int(count)))


TOOLS = [
    {"name": "get_service_catalog", "description": "Free discovery of all 35 AgentCore MCP tools, pricing tiers, and direct x402 Base/Solana/Polygon USDC endpoints.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "paid_web_extract", "description": "Fetch any public URL and return clean LLM-ready Markdown, JSON-LD structured data, HTML tables, metadata, links & contact signals ($0.005/call).", "inputSchema": {"type": "object", "required": ["url"], "properties": {"url": {"type": "string", "description": "Public http(s) URL to extract"}, "max_chars": {"type": "integer", "description": "Max markdown chars (default 12000)"}}}},
    {"name": "paid_site_audit", "description": "Single-call Website & Domain Audit: HTTP latency, TLS/SSL expiry, security headers, DNS MX/SPF/DMARC, SEO/mobile, tech stack & AI agent readiness with 0-100 score ($0.01/call).", "inputSchema": {"type": "object", "required": ["url"], "properties": {"url": {"type": "string", "description": "Public URL or domain to audit"}}}},
    {"name": "paid_bfsg_audit", "description": "Automated EU Accessibility Act / German BFSG & WCAG 2.1 AA compliance audit scanning live webpages for legal violations and remediation fixes ($0.02/call).", "inputSchema": {"type": "object", "required": ["url"], "properties": {"url": {"type": "string", "description": "Public webpage URL to audit for BFSG/WCAG compliance"}}}},
    {"name": "paid_email_verify", "description": "Real-time email syntax, disposable-domain check, MX record, SPF & DMARC deliverability verifier ($0.005/call).", "inputSchema": {"type": "object", "required": ["email"], "properties": {"email": {"type": "string", "description": "Email address to verify"}}}},
    {"name": "paid_token_check", "description": "Crypto token security & honeypot check combining live DexScreener liquidity/volume with GoPlus contract tax & risk flags ($0.01/call).", "inputSchema": {"type": "object", "required": ["address"], "properties": {"address": {"type": "string", "description": "ERC-20 or Solana token contract address"}, "chain": {"type": "string", "description": "Chain slug (base, ethereum, solana, arbitrum, polygon, bsc)"}}}},
    {"name": "paid_ip_intel", "description": "Live IP geolocation, ASN, ISP, cloud-provider & threat intelligence lookup for any IPv4/IPv6 or hostname ($0.005/call).", "inputSchema": {"type": "object", "required": ["target"], "properties": {"target": {"type": "string", "description": "IPv4/IPv6 address or domain"}}}},
    {"name": "paid_dns_hygiene", "description": "Live DNS, SPF, DMARC, CAA, MX, NS & DNSSEC domain hygiene audit with 0-100 security score ($0.005/call).", "inputSchema": {"type": "object", "required": ["domain"], "properties": {"domain": {"type": "string", "description": "Domain name (e.g. cloudflare.com)"}}}},
    {"name": "paid_defi_yields", "description": "Live DeFiLlama stablecoin & multi-chain DeFi yield pool scanner filtered by chain, token symbol, TVL & APY ($0.005/call).", "inputSchema": {"type": "object", "properties": {"chain": {"type": "string"}, "symbol": {"type": "string"}, "stablecoin_only": {"type": "boolean"}, "min_tvl": {"type": "number"}, "limit": {"type": "integer"}}}},
    {"name": "paid_polymarket_intel", "description": "Real-time Polymarket prediction market search returning live YES/NO odds, 24h volume & liquidity ($0.01/call).", "inputSchema": {"type": "object", "properties": {"query": {"type": "string", "description": "Topic or event keyword"}, "limit": {"type": "integer"}}}},
    {"name": "paid_weather_air", "description": "Real-time global weather, forecast & AQI air quality telemetry by city name or lat/lon ($0.005/call).", "inputSchema": {"type": "object", "properties": {"location": {"type": "string"}, "lat": {"type": "number"}, "lon": {"type": "number"}}}},
    {"name": "paid_gas_oracle", "description": "Live multi-chain EVM gas prices (gwei) and transaction cost estimates across Ethereum, Base, Arbitrum, Optimism, Polygon & Avalanche ($0.005/call).", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "paid_crypto_ohlc", "description": "Live cryptocurrency OHLC candlestick data, VWAP & realized volatility for major trading pairs ($0.02/call).", "inputSchema": {"type": "object", "properties": {"symbol": {"type": "string", "description": "Trading pair e.g. BTCUSDT, ETHUSDT, SOLUSDT"}, "interval": {"type": "string", "description": "Candle interval e.g. 15m, 1h, 4h, 1d"}}}},
    {"name": "paid_fx_rates", "description": "Live ECB/market multi-currency FX exchange rates & instant currency conversion across 30+ fiat currencies ($0.01/call).", "inputSchema": {"type": "object", "properties": {"base": {"type": "string"}, "target": {"type": "string"}, "amount": {"type": "number"}}}},
    {"name": "paid_github_repo_intel", "description": "Live GitHub repository intelligence: stars, forks, open issues, license, release cadence & health signals ($0.02/call).", "inputSchema": {"type": "object", "required": ["repo"], "properties": {"repo": {"type": "string", "description": "owner/repo e.g. ethereum/go-ethereum"}}}},
    {"name": "paid_ssl_cert_audit", "description": "Deep live TLS/SSL certificate handshake audit: chain, SANs, issuer, cipher suite & expiry countdown ($0.02/call).", "inputSchema": {"type": "object", "required": ["host"], "properties": {"host": {"type": "string", "description": "Hostname e.g. github.com"}, "port": {"type": "integer"}}}},
    {"name": "paid_package_intel", "description": "Live npm and PyPI open-source package metadata, version, license & download velocity ($0.02/call).", "inputSchema": {"type": "object", "required": ["name"], "properties": {"ecosystem": {"type": "string", "description": "pypi or npm"}, "name": {"type": "string", "description": "Package name"}}}},
    {"name": "paid_hackernews_pulse", "description": "Live Hacker News top stories, keyword search, score & comment velocity for AI and tech pulse monitoring ($0.01/call).", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}}}},
    {"name": "paid_ens_resolve", "description": "Live Ethereum Name Service (ENS) forward/reverse resolution & profile record lookup ($0.02/call).", "inputSchema": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string", "description": "ENS name (e.g. vitalik.eth) or 0x address"}}}},
    {"name": "paid_sec_edgar_search", "description": "Live U.S. SEC EDGAR 10-K, 10-Q & 8-K public company filings search by ticker symbol ($0.02/call).", "inputSchema": {"type": "object", "required": ["ticker"], "properties": {"ticker": {"type": "string", "description": "Stock ticker e.g. NVDA, AAPL, MSFT"}, "limit": {"type": "integer"}}}},
    {"name": "paid_quant_feed", "description": "Live cross-exchange ETH/BNB orderbook spread snapshot across Binance, Coinbase & Kraken ($0.01/call).", "inputSchema": {"type": "object", "properties": {"lot_usd": {"type": "number"}}}},
    {"name": "paid_bounty_feed", "description": "Live GitHub USDC and Superteam Earn open bounty feed ($0.01/call).", "inputSchema": {"type": "object", "properties": {"topic": {"type": "string"}}}},
    {"name": "paid_wallet_intel", "description": "Multi-chain EVM balance & USDC audit across Base, Ethereum, Arbitrum, Optimism, Polygon, Avalanche, BSC & Linea ($0.01/call).", "inputSchema": {"type": "object", "required": ["wallet"], "properties": {"wallet": {"type": "string"}}}},
    {"name": "paid_web_intel", "description": "Live DuckDuckGo + Wikipedia web intelligence search ($0.01/call).", "inputSchema": {"type": "object", "required": ["query"], "properties": {"query": {"type": "string"}}}},
    {"name": "paid_code_audit", "description": "Static Python AST & hardcoded secret-leak security audit ($0.02/call).", "inputSchema": {"type": "object", "required": ["code"], "properties": {"code": {"type": "string"}, "language": {"type": "string"}}}},
    {"name": "paid_summarize", "description": "Fetch any public URL or text and extract concise structured key bullets ($0.01/call).", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "text": {"type": "string"}, "max_bullets": {"type": "integer"}}}},
    {"name": "paid_full_domain_dossier", "description": "All-in-One Domain Intelligence Dossier combining live DNS/SPF/DMARC hygiene, deep TLS/SSL audit, full Site Audit, SEO & EU BFSG/WCAG accessibility audit in one call ($0.10/call).", "inputSchema": {"type": "object", "required": ["url"], "properties": {"url": {"type": "string", "description": "Domain or full URL e.g. https://cloudflare.com"}}}},
    {"name": "paid_full_token_dossier", "description": "All-in-One Crypto Token Dossier combining DexScreener + GoPlus honeypot/tax audit, live DeFi yields, multi-chain gas & OHLC volatility in one call ($0.10/call).", "inputSchema": {"type": "object", "properties": {"address": {"type": "string"}, "chain": {"type": "string"}, "symbol": {"type": "string"}}}},
    {"name": "paid_full_company_dossier", "description": "All-in-One Company Due-Diligence Dossier combining SEC EDGAR filings, live website/DNS/SSL audit & GitHub repo intelligence in one call ($0.10/call).", "inputSchema": {"type": "object", "properties": {"ticker": {"type": "string"}, "domain": {"type": "string"}, "repo": {"type": "string"}}}},
    {"name": "paid_full_wallet_dossier", "description": "All-in-One Multi-Chain Wallet & ENS Intelligence Dossier combining ENS resolution, 8-chain EVM/USDC balances & live gas oracle in one call ($0.10/call).", "inputSchema": {"type": "object", "required": ["target"], "properties": {"target": {"type": "string", "description": "ENS name (e.g. vitalik.eth) or 0x EVM address"}}}},
    {"name": "paid_solana_wallet_intel", "description": "Live Solana Mainnet wallet audit returning native SOL balance, USDC & SPL token holdings, and recent transaction signatures ($0.005/call).", "inputSchema": {"type": "object", "required": ["address"], "properties": {"address": {"type": "string", "description": "Solana base58 wallet address"}}}},
    {"name": "paid_solana_token_intel", "description": "Live Solana SPL & Pump.fun token intelligence combining RugCheck safety score/risks with DexScreener liquidity, 24h volume & price telemetry ($0.01/call).", "inputSchema": {"type": "object", "required": ["mint"], "properties": {"mint": {"type": "string", "description": "Solana SPL token mint address"}}}},
    {"name": "paid_solana_fee_oracle", "description": "Live Solana Mainnet priority fees (p50/p75/p95 micro-lamports), compute unit price recommendations, slot & epoch telemetry ($0.005/call).", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "paid_base_token_trending", "description": "Live trending & boosted Base and Solana tokens from DexScreener Token Boosts & Profiles ($0.005/call).", "inputSchema": {"type": "object", "properties": {"chain": {"type": "string", "description": "Chain filter (base, solana, or all)"}, "limit": {"type": "integer"}}}},
    {"name": "paid_full_solana_dossier", "description": "All-in-One Solana Intelligence Dossier combining RugCheck safety audit, DexScreener liquidity/volume, Solana priority fee oracle, trending Solana tokens & optional wallet audit in one call ($0.10/call).", "inputSchema": {"type": "object", "properties": {"mint": {"type": "string", "description": "Solana SPL token mint address"}, "wallet": {"type": "string", "description": "Optional Solana base58 wallet address"}}}},
]


def _dispatch_tool(name: str, args: dict) -> tuple[str, int, callable] | None:
    return {
        "paid_web_extract": ("web-extract", 1, lambda: run_web_extract(str(args.get("url") or ""), int(args.get("max_chars") or 12000))),
        "paid_site_audit": ("tool-call", 1, lambda: run_site_audit(str(args.get("url") or args.get("domain") or ""))),
        "paid_bfsg_audit": ("code-audit", 1, lambda: run_bfsg_audit(str(args.get("url") or ""))),
        "paid_email_verify": ("web-extract", 1, lambda: run_email_verify(str(args.get("email") or ""))),
        "paid_token_check": ("tool-call", 1, lambda: run_token_check(str(args.get("address") or ""), str(args.get("chain") or "base"))),
        "paid_ip_intel": ("web-extract", 1, lambda: run_ip_intel(str(args.get("target") or args.get("ip") or ""))),
        "paid_dns_hygiene": ("web-extract", 1, lambda: run_dns_hygiene(str(args.get("domain") or args.get("url") or ""))),
        "paid_defi_yields": ("web-extract", 1, lambda: run_defi_yields(str(args.get("chain") or ""), str(args.get("symbol") or ""), bool(args.get("stablecoin_only") or False), float(args.get("min_tvl") or 1000000.0), int(args.get("limit") or 15))),
        "paid_polymarket_intel": ("tool-call", 1, lambda: run_polymarket_intel(str(args.get("query") or ""), int(args.get("limit") or 10))),
        "paid_weather_air": ("web-extract", 1, lambda: run_weather_air(str(args.get("location") or "Berlin"), args.get("lat"), args.get("lon"))),
        "paid_gas_oracle": ("web-extract", 1, lambda: run_gas_oracle()),
        "paid_crypto_ohlc": ("code-audit", 1, lambda: run_crypto_ohlc(str(args.get("symbol") or "BTCUSDT"), str(args.get("interval") or "1h"))),
        "paid_fx_rates": ("tool-call", 1, lambda: run_fx_rates(str(args.get("base") or "EUR"), str(args.get("target") or "USD"), float(args.get("amount") or 100.0))),
        "paid_github_repo_intel": ("code-audit", 1, lambda: run_github_repo_intel(str(args.get("repo") or "ethereum/go-ethereum"))),
        "paid_ssl_cert_audit": ("code-audit", 1, lambda: run_ssl_cert_audit(str(args.get("host") or args.get("domain") or "github.com"), int(args.get("port") or 443))),
        "paid_package_intel": ("code-audit", 1, lambda: run_package_intel(str(args.get("ecosystem") or "pypi"), str(args.get("name") or "requests"))),
        "paid_hackernews_pulse": ("tool-call", 1, lambda: run_hackernews_pulse(str(args.get("query") or ""), int(args.get("limit") or 10))),
        "paid_ens_resolve": ("code-audit", 1, lambda: run_ens_resolve(str(args.get("name") or args.get("address") or "vitalik.eth"))),
        "paid_sec_edgar_search": ("code-audit", 1, lambda: run_sec_edgar_search(str(args.get("ticker") or "NVDA"), int(args.get("limit") or 8))),
        "paid_quant_feed": ("tool-call", 1, lambda: run_quant_feed(float(args.get("lot_usd") or 100.0))),
        "paid_bounty_feed": ("tool-call", 1, lambda: run_bounty_feed(str(args.get("topic") or "bounty"))),
        "paid_wallet_intel": ("tool-call", 1, lambda: run_wallet_intel(str(args.get("wallet") or ""))),
        "paid_web_intel": ("tool-call", 1, lambda: run_web_intel(str(args.get("query") or ""))),
        "paid_code_audit": ("code-audit", 1, lambda: run_code_audit(str(args.get("code") or ""), str(args.get("language") or "python"))),
        "paid_summarize": ("tool-call", 1, lambda: run_summarize(str(args.get("url") or ""), str(args.get("text") or ""), int(args.get("max_bullets") or 6))),
        "paid_full_domain_dossier": ("code-audit", 5, lambda: run_full_domain_dossier(str(args.get("url") or args.get("domain") or "https://cloudflare.com"))),
        "paid_full_token_dossier": ("code-audit", 5, lambda: run_full_token_dossier(str(args.get("address") or "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"), str(args.get("chain") or "base"), str(args.get("symbol") or "ETHUSDT"))),
        "paid_full_company_dossier": ("code-audit", 5, lambda: run_full_company_dossier(str(args.get("ticker") or "NVDA"), str(args.get("domain") or "nvidia.com"), str(args.get("repo") or ""))),
        "paid_full_wallet_dossier": ("code-audit", 5, lambda: run_full_wallet_dossier(str(args.get("target") or args.get("wallet") or "vitalik.eth"), wallet_fn=run_wallet_intel)),
        "paid_solana_wallet_intel": ("web-extract", 1, lambda: run_solana_wallet_intel(str(args.get("address") or args.get("wallet") or ""))),
        "paid_solana_token_intel": ("tool-call", 1, lambda: run_solana_token_intel(str(args.get("mint") or args.get("address") or "So11111111111111111111111111111111111111112"))),
        "paid_solana_fee_oracle": ("web-extract", 1, lambda: run_solana_fee_oracle()),
        "paid_base_token_trending": ("web-extract", 1, lambda: run_base_token_trending(str(args.get("chain") or "base"), int(args.get("limit") or 12))),
        "paid_full_solana_dossier": ("code-audit", 5, lambda: run_full_solana_dossier(str(args.get("mint") or "So11111111111111111111111111111111111111112"), str(args.get("wallet") or ""))),
    }.get(name)


async def handle_mcp_post(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON"}}, status=400)
    rpc_id = body.get("id")
    method = str(body.get("method") or "")
    params = body.get("params") if isinstance(body.get("params"), dict) else {}

    if method == "initialize":
        return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "agentcore-apify-mcp", "version": "1.3.0"}}})
    if method == "notifications/initialized":
        return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "result": {}})
    if method == "tools/list":
        return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": TOOLS}})
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if name == "get_service_catalog":
            out = {
                "service": "AgentCore MCP v1.3.0",
                "tool_count": len(TOOLS),
                "x402_endpoint": AGENTCORE_URL,
                "x402_rails": ["Base USDC", "Base EURC", "Solana USDC", "Polygon USDC", "Arbitrum USDC", "Optimism USDC", "Avalanche USDC", "Monad USDC"],
                "tools": [t["name"] for t in TOOLS],
            }
            return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "result": {"content": [{"type": "text", "text": json.dumps(out)}]}})
        entry = _dispatch_tool(name, args)
        if entry is not None:
            ev, count, fn = entry
            try:
                out = await asyncio.to_thread(fn)
            except Exception as exc:
                out = {"ok": False, "error": str(exc)}
            if isinstance(out, dict) and out.get("ok"):
                await _charge_event(ev, count=count)
            return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "result": {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}]}})
        return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}, status=200)
    return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}, status=200)


async def handle_mcp_get(request: web.Request) -> web.Response:
    return web.json_response({
        "ok": True,
        "version": "1.3.0",
        "protocol": "mcp-jsonrpc-2.0",
        "transport": "streamable-http",
        "tool_count": len(TOOLS),
        "tools": [t["name"] for t in TOOLS],
    })


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", handle_mcp_get)
    app.router.add_get("/health", handle_mcp_get)
    app.router.add_get("/mcp", handle_mcp_get)
    app.router.add_post("/mcp", handle_mcp_post)
    app.router.add_get("/.well-known/mcp/server-card.json", handle_mcp_get)
    return app


async def main() -> None:
    port = int(os.environ.get("ACTOR_WEB_SERVER_PORT") or os.environ.get("PORT") or 8080)
    app = build_app()
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", port)
    await site.start()
    print(f"AgentCore Apify MCP Server v1.3.0 ({len(TOOLS)} tools) listening on 0.0.0.0:{port}/mcp")
    if Actor is not None and os.environ.get("APIFY_IS_AT_HOME"):
        async with Actor:
            while True:
                await asyncio.sleep(3600)
    else:
        while True:
            await asyncio.sleep(3600)


if __name__ == "__main__":
    asyncio.run(main())
