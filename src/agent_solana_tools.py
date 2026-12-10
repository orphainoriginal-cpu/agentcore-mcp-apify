#!/usr/bin/env python3
"""
AgentCore Solana-Native & Crypto-Trending x402 Tools (Pure Python stdlib)
-------------------------------------------------------------------------
Targets high-demand Solana & Base autonomous trading-agent endpoints:
  1. run_solana_wallet_intel  ($0.005) — SOL balance, SPL tokens, USDC & recent TXs
  2. run_solana_token_intel   ($0.01)  — RugCheck safety + DexScreener liquidity/volume
  3. run_solana_fee_oracle    ($0.001) — Live Solana priority fees, slot & epoch telemetry
  4. run_base_token_trending  ($0.005) — Trending/boosted Base & Solana tokens (DexScreener)
  5. run_full_solana_dossier  ($0.10)  — All-in-One parallel Solana token + RugCheck + DEX + fee dossier
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

SOLANA_RPCS = (
    "https://api.mainnet-beta.solana.com",
    "https://solana-rpc.publicnode.com",
)
SOLANA_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
BASE58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _http_json(url: str, method: str = "GET", body: dict | None = None, timeout: int = 8) -> dict | list:
    headers = {
        "User-Agent": "AgentCore/1.3 (+https://agent-core-m4wc52nfaq-ey.a.run.app)",
        "Accept": "application/json",
    }
    raw = None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=raw, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "ignore"))


def _solana_rpc(method: str, params: list, timeout: int = 8) -> dict:
    last_err = None
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    for rpc in SOLANA_RPCS:
        try:
            res = _http_json(rpc, "POST", payload, timeout=timeout)
            if isinstance(res, dict) and "result" in res:
                return res
            last_err = res.get("error") if isinstance(res, dict) else "unexpected_response"
        except Exception as exc:
            last_err = str(exc)
    raise RuntimeError(f"Solana RPC {method} failed: {last_err}")


def run_solana_wallet_intel(address: str = "3CWgaDr4QrXJzVP4FM17wN8927SwQc9k7NsX8vQr5d9B") -> dict:
    addr = (address or "").strip() or "3CWgaDr4QrXJzVP4FM17wN8927SwQc9k7NsX8vQr5d9B"
    if not BASE58_RE.match(addr):
        return {"ok": False, "error": "Invalid Solana base58 address."}

    def _get_sol():
        r = _solana_rpc("getBalance", [addr, {"commitment": "confirmed"}])
        lamports = int((r.get("result") or {}).get("value") or 0)
        return round(lamports / 1e9, 9)

    def _get_tokens():
        r = _solana_rpc(
            "getTokenAccountsByOwner",
            [addr, {"programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"}, {"encoding": "jsonParsed"}],
        )
        out = []
        usdc_bal = 0.0
        for acc in (r.get("result") or {}).get("value") or []:
            info = ((acc.get("account") or {}).get("data") or {}).get("parsed", {}).get("info", {})
            mint = str(info.get("mint") or "")
            ta = info.get("tokenAmount") or {}
            ui = float(ta.get("uiAmount") or 0.0)
            if mint == SOLANA_USDC_MINT:
                usdc_bal += ui
            if ui > 0 or mint == SOLANA_USDC_MINT:
                out.append({"mint": mint, "amount": ui, "decimals": ta.get("decimals", 0)})
        out.sort(key=lambda x: x["amount"], reverse=True)
        return round(usdc_bal, 6), out[:25]

    def _get_sigs():
        r = _solana_rpc("getSignaturesForAddress", [addr, {"limit": 8}])
        sigs = []
        for s in (r.get("result") or [])[:8]:
            sigs.append({
                "signature": s.get("signature"),
                "slot": s.get("slot"),
                "block_time": s.get("blockTime"),
                "err": s.get("err"),
            })
        return sigs

    with ThreadPoolExecutor(max_workers=3) as ex:
        f_sol = ex.submit(_get_sol)
        f_tok = ex.submit(_get_tokens)
        f_sig = ex.submit(_get_sigs)
        sol_bal = f_sol.result()
        usdc_bal, tokens = f_tok.result()
        recent_txs = f_sig.result()

    return {
        "ok": True,
        "checked_at": _utc_now(),
        "network": "solana-mainnet",
        "address": addr,
        "sol_balance": sol_bal,
        "usdc_balance": usdc_bal,
        "spl_token_count": len(tokens),
        "spl_tokens": tokens,
        "recent_signatures": recent_txs,
    }


def run_solana_token_intel(mint: str = "So11111111111111111111111111111111111111112") -> dict:
    m = (mint or "").strip() or "So11111111111111111111111111111111111111112"
    if not BASE58_RE.match(m):
        return {"ok": False, "error": "Invalid Solana SPL mint address."}

    def _dex():
        try:
            d = _http_json(f"https://api.dexscreener.com/latest/dex/tokens/{urllib.parse.quote(m)}", timeout=7)
            pairs = [p for p in (d.get("pairs") or []) if (p.get("chainId") or "").lower() == "solana"]
            pairs.sort(key=lambda p: float((p.get("liquidity") or {}).get("usd") or 0), reverse=True)
            top = pairs[0] if pairs else {}
            return {
                "ok": bool(pairs),
                "pair_count": len(pairs),
                "symbol": (top.get("baseToken") or {}).get("symbol"),
                "name": (top.get("baseToken") or {}).get("name"),
                "dex": top.get("dexId"),
                "price_usd": top.get("priceUsd"),
                "liquidity_usd": (top.get("liquidity") or {}).get("usd"),
                "volume_24h_usd": (top.get("volume") or {}).get("h24"),
                "price_change_24h_pct": (top.get("priceChange") or {}).get("h24"),
                "txns_24h": (top.get("txns") or {}).get("h24"),
                "fdv": top.get("fdv"),
                "pair_url": top.get("url"),
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _rugcheck():
        try:
            rc = _http_json(f"https://api.rugcheck.xyz/v1/tokens/{urllib.parse.quote(m)}/report/summary", timeout=7)
            risks = rc.get("risks") or []
            return {
                "ok": True,
                "score": rc.get("score"),
                "score_normalised": rc.get("score_normalised"),
                "rugged": rc.get("rugged"),
                "risk_count": len(risks),
                "risks": [{"name": r.get("name"), "level": r.get("level"), "value": r.get("value")} for r in risks[:8]],
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    with ThreadPoolExecutor(max_workers=2) as ex:
        f_dex = ex.submit(_dex)
        f_rc = ex.submit(_rugcheck)
        dex = f_dex.result()
        rc = f_rc.result()

    return {
        "ok": bool(dex.get("ok") or rc.get("ok")),
        "checked_at": _utc_now(),
        "network": "solana-mainnet",
        "mint": m,
        "market": dex,
        "rugcheck": rc,
    }


def run_solana_fee_oracle() -> dict:
    def _fees():
        r = _solana_rpc("getRecentPrioritizationFees", [])
        vals = sorted(int(x.get("prioritizationFee") or 0) for x in (r.get("result") or []))
        if not vals:
            return {"samples": 0, "p50_microlamports": 0, "p75_microlamports": 0, "p95_microlamports": 0, "max_microlamports": 0}
        n = len(vals)
        return {
            "samples": n,
            "min_microlamports": vals[0],
            "p50_microlamports": vals[n // 2],
            "p75_microlamports": vals[int(n * 0.75)],
            "p95_microlamports": vals[min(n - 1, int(n * 0.95))],
            "max_microlamports": vals[-1],
        }

    def _epoch():
        r = _solana_rpc("getEpochInfo", [])
        res = r.get("result") or {}
        return {
            "epoch": res.get("epoch"),
            "absolute_slot": res.get("absoluteSlot"),
            "block_height": res.get("blockHeight"),
            "slot_index": res.get("slotIndex"),
            "slots_in_epoch": res.get("slotsInEpoch"),
            "transaction_count": res.get("transactionCount"),
        }

    with ThreadPoolExecutor(max_workers=2) as ex:
        f_fees = ex.submit(_fees)
        f_ep = ex.submit(_epoch)
        fees = f_fees.result()
        ep = f_ep.result()

    return {
        "ok": True,
        "checked_at": _utc_now(),
        "network": "solana-mainnet",
        "base_signature_fee_lamports": 5000,
        "priority_fees": fees,
        "recommended_compute_unit_price": {
            "standard": max(1000, fees.get("p50_microlamports", 0)),
            "fast": max(10000, fees.get("p75_microlamports", 0)),
            "turbo": max(50000, fees.get("p95_microlamports", 0)),
        },
        "epoch_info": ep,
    }


def run_base_token_trending(chain: str = "base", limit: int = 12) -> dict:
    ch = (chain or "base").strip().lower()
    lim = max(1, min(int(limit or 12), 25))
    items = []
    for url in (
        "https://api.dexscreener.com/token-boosts/top/v1",
        "https://api.dexscreener.com/token-profiles/latest/v1",
    ):
        try:
            raw = _http_json(url, timeout=7)
            if isinstance(raw, list):
                items.extend(raw)
        except Exception:
            pass
    if not items:
        return {"ok": False, "error": "DexScreener trending feed unavailable"}
    seen = set()
    filtered = []
    for x in items:
        cid = (x.get("chainId") or "").lower()
        addr = str(x.get("tokenAddress") or "")
        key = (cid, addr.lower())
        if not addr or key in seen:
            continue
        if not ch or ch == "all" or cid == ch:
            seen.add(key)
            filtered.append(x)
    fallback_all = False
    if not filtered and ch not in ("", "all"):
        fallback_all = True
        for x in items:
            cid = (x.get("chainId") or "").lower()
            addr = str(x.get("tokenAddress") or "")
            key = (cid, addr.lower())
            if addr and key not in seen:
                seen.add(key)
                filtered.append(x)
    out = []
    for x in filtered[:lim]:
        out.append({
            "chain": x.get("chainId"),
            "token_address": x.get("tokenAddress"),
            "description": (x.get("description") or "")[:140],
            "total_boost_amount": x.get("totalAmount"),
            "recent_boost": x.get("amount"),
            "url": x.get("url"),
        })
    return {
        "ok": True,
        "checked_at": _utc_now(),
        "chain_filter": ch,
        "fallback_to_all_chains": fallback_all,
        "count": len(out),
        "trending_tokens": out,
    }


def run_full_solana_dossier(mint: str = "So11111111111111111111111111111111111111112", wallet: str = "") -> dict:
    m = (mint or "").strip() or "So11111111111111111111111111111111111111112"
    w = (wallet or "").strip()
    with ThreadPoolExecutor(max_workers=4) as ex:
        f_tok = ex.submit(run_solana_token_intel, m)
        f_fee = ex.submit(run_solana_fee_oracle)
        f_tr = ex.submit(run_base_token_trending, "solana", 6)
        f_wal = ex.submit(run_solana_wallet_intel, w) if (w and BASE58_RE.match(w)) else None
        tok = f_tok.result()
        fee = f_fee.result()
        tr = f_tr.result()
        wal = f_wal.result() if f_wal else None

    return {
        "ok": bool(tok.get("ok") or fee.get("ok")),
        "dossier_type": "full_solana_intelligence_dossier",
        "checked_at": _utc_now(),
        "mint": m,
        "token_intel": tok,
        "solana_fee_oracle": fee,
        "solana_trending": tr,
        "wallet_intel": wal,
    }
