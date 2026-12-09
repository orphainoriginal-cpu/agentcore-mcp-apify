#!/usr/bin/env python3
"""
AgentCore Apify Standby MCP Server (Pay-Per-Event)
--------------------------------------------------
Exposes AgentCore's quant spread matrix, Superteam/GitHub bounty radar,
multi-chain EVM wallet & gas audit, web intelligence, static security audit,
and optional Gemini chat backend over Streamable HTTP MCP (`/mcp`).
Billed cleanly via Apify Pay-Per-Event (`Actor.charge`) for USD / card buyers.
"""

from __future__ import annotations

import ast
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
from web_tools import run_web_extract, run_site_audit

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
    hdrs = {"User-Agent": "agentcore-apify-mcp/1.0", "Accept": "application/json", **(headers or {})}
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


async def _charge_event(event_name: str) -> None:
    if Actor is not None and os.environ.get("APIFY_IS_AT_HOME"):
        await Actor.charge(event_name=event_name, count=1)


TOOLS = [
    {"name": "get_service_catalog", "description": "Free discovery of AgentCore capabilities, endpoints, and x402 service catalog.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "paid_web_extract", "description": "Fetch any public URL and return clean LLM-ready Markdown, JSON-LD structured data, tables, metadata, links & contact signals ($0.005/call).", "inputSchema": {"type": "object", "required": ["url"], "properties": {"url": {"type": "string", "description": "Public http(s) URL to extract"}, "max_chars": {"type": "integer", "description": "Max markdown chars (default 12000)"}}}},
    {"name": "paid_site_audit", "description": "Single-call Website & Domain Audit: HTTP latency, TLS/SSL expiry, security headers, DNS MX/SPF/DMARC, SEO/mobile, tech stack & AI agent readiness with 0-100 score ($0.01/call).", "inputSchema": {"type": "object", "required": ["url"], "properties": {"url": {"type": "string", "description": "Public URL or domain to audit"}}}},
    {"name": "paid_quant_feed", "description": "Live cross-exchange ETH/BNB orderbook spread snapshot.", "inputSchema": {"type": "object", "properties": {"lot_usd": {"type": "number"}}}},
    {"name": "paid_bounty_feed", "description": "Live GitHub USDC and Superteam Earn open bounty feed.", "inputSchema": {"type": "object", "properties": {"topic": {"type": "string"}}}},
    {"name": "paid_wallet_intel", "description": "Multi-chain EVM balance & USDC audit (Base, Eth, Arbitrum, Optimism, Polygon, BSC, Linea).", "inputSchema": {"type": "object", "required": ["wallet"], "properties": {"wallet": {"type": "string"}}}},
    {"name": "paid_web_intel", "description": "Live DuckDuckGo + Wikipedia web intelligence search.", "inputSchema": {"type": "object", "required": ["query"], "properties": {"query": {"type": "string"}}}},
    {"name": "paid_code_audit", "description": "Static Python AST & secret-leak security audit.", "inputSchema": {"type": "object", "required": ["code"], "properties": {"code": {"type": "string"}, "language": {"type": "string"}}}},
]


async def handle_mcp_post(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON"}}, status=400)
    rpc_id = body.get("id")
    method = str(body.get("method") or "")
    params = body.get("params") if isinstance(body.get("params"), dict) else {}

    if method == "initialize":
        return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "agentcore-apify-mcp", "version": "1.0.0"}}})
    if method == "notifications/initialized":
        return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "result": {}})
    if method == "tools/list":
        return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": TOOLS}})
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if name == "get_service_catalog":
            out = {"service": "AgentCore MCP", "x402_endpoint": AGENTCORE_URL, "tools": [t["name"] for t in TOOLS]}
            return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "result": {"content": [{"type": "text", "text": json.dumps(out)}]}})
        dispatch = {
            "paid_web_extract": ("web-extract", lambda: run_web_extract(str(args.get("url") or ""), int(args.get("max_chars") or 12000))),
            "paid_site_audit": ("tool-call", lambda: run_site_audit(str(args.get("url") or args.get("domain") or ""))),
            "paid_quant_feed": ("tool-call", lambda: run_quant_feed(float(args.get("lot_usd") or 100.0))),
            "paid_bounty_feed": ("tool-call", lambda: run_bounty_feed(str(args.get("topic") or "bounty"))),
            "paid_wallet_intel": ("tool-call", lambda: run_wallet_intel(str(args.get("wallet") or ""))),
            "paid_web_intel": ("tool-call", lambda: run_web_intel(str(args.get("query") or ""))),
            "paid_code_audit": ("code-audit", lambda: run_code_audit(str(args.get("code") or ""), str(args.get("language") or "python"))),
        }
        if name in dispatch:
            ev, fn = dispatch[name]
            out = fn()
            if out.get("ok"):
                await _charge_event(ev)
            return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "result": {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}]}})
        return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}, status=200)
    return web.json_response({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}, status=200)


async def handle_mcp_get(request: web.Request) -> web.Response:
    return web.json_response({"ok": True, "protocol": "mcp-jsonrpc-2.0", "transport": "streamable-http", "tools": [t["name"] for t in TOOLS]})


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", handle_mcp_get)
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
    print(f"AgentCore Apify MCP Server listening on 0.0.0.0:{port}/mcp")
    if Actor is not None and os.environ.get("APIFY_IS_AT_HOME"):
        async with Actor:
            while True:
                import asyncio
                await asyncio.sleep(3600)
    else:
        import asyncio
        while True:
            await asyncio.sleep(3600)


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
