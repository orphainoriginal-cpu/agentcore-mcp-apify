#!/usr/bin/env python3
"""
agent_dossier_tools.py - 4 High-Value $0.10 All-in-One Composite x402 Dossiers
------------------------------------------------------------------------------
Bundles 3-5 authoritative live intelligence checks in parallel into one $0.10
Base-USDC x402 API call (saving buyer agents multiple round-trips and fees):
  1. run_full_domain_dossier(url)                  ($0.10) - Site + BFSG + DNS + SSL + IP
  2. run_full_token_dossier(address, chain, sym)   ($0.10) - Token + DeFi Yields + OHLC + Gas
  3. run_full_company_dossier(ticker, domain, repo)($0.10) - SEC EDGAR + GitHub + DNS + SSL
  4. run_full_wallet_dossier(target)               ($0.10) - ENS + 5-Chain Wallet + Gas Oracle
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import re
import urllib.parse


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_run(fn, *args, **kwargs) -> dict:
    try:
        res = fn(*args, **kwargs)
        return res if isinstance(res, dict) else {"ok": True, "data": res}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:180]}


def _extract_host(raw: str) -> str:
    u = str(raw or "").strip()
    if not u:
        return ""
    if not re.match(r"^https?://", u, re.I):
        u = "https://" + u
    return (urllib.parse.urlparse(u).hostname or "").lower()


# ---------------------------------------------------------------------------
# 1. Full Domain Dossier ($0.10): Site + BFSG + DNS + SSL + IP
# ---------------------------------------------------------------------------
def run_full_domain_dossier(url: str = "https://cloudflare.com") -> dict:
    target = str(url or "https://cloudflare.com").strip()
    if not re.match(r"^https?://", target, re.I):
        target = "https://" + target
    host = _extract_host(target)
    if not host:
        return {"ok": False, "error": "Valid public URL or domain required"}

    import agent_web_tools as awt
    import agent_verify_tools as avt
    import agent_market_tools as amt
    import agent_parallel_tools as apt

    with ThreadPoolExecutor(max_workers=5) as ex:
        f_site = ex.submit(_safe_run, awt.run_site_audit, target)
        f_dns = ex.submit(_safe_run, amt.run_dns_hygiene, host)
        f_ssl = ex.submit(_safe_run, apt.run_ssl_cert_audit, host)
        f_ip = ex.submit(_safe_run, avt.run_ip_intel, host)

        site = f_site.result()
        dns = f_dns.result()
        ssl_info = f_ssl.result()
        ip_info = f_ip.result()

    bfsg = (site.get("bfsg_accessibility") if isinstance(site, dict) else {}) or {}
    scores = [s for s in (site.get("score"), bfsg.get("bfsg_score"), dns.get("score"), ssl_info.get("score")) if isinstance(s, (int, float))]
    composite = round(sum(scores) / len(scores), 1) if scores else None

    return {
        "ok": True,
        "dossier_type": "full-domain-dossier",
        "checked_at": _utc_now(),
        "url": target,
        "host": host,
        "composite_score": composite,
        "summary": {
            "site_score": site.get("score"),
            "site_grade": site.get("grade"),
            "bfsg_score": bfsg.get("bfsg_score"),
            "bfsg_risk": bfsg.get("bfsg_risk"),
            "mail_grade": dns.get("mail_grade"),
            "tls_grade": ssl_info.get("grade"),
            "tls_days_left": ssl_info.get("days_until_expiry"),
            "cloud_or_cdn": ip_info.get("cloud_or_cdn_provider"),
        },
        "site_audit": site,
        "dns_hygiene": dns,
        "ssl_certificate": ssl_info,
        "ip_intelligence": ip_info,
    }


# ---------------------------------------------------------------------------
# 2. Full Token Dossier ($0.10): On-Chain Token + DeFi Yields + OHLC + Gas
# ---------------------------------------------------------------------------
def run_full_token_dossier(
    address: str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    chain: str = "base",
    symbol: str = "ETHUSDT",
) -> dict:
    import agent_verify_tools as avt
    import agent_market_tools as amt
    import agent_parallel_tools as apt

    addr = str(address or "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").strip()
    ch = str(chain or "base").strip().lower()
    sym = str(symbol or "ETHUSDT").strip().upper()

    with ThreadPoolExecutor(max_workers=4) as ex:
        f_tok = ex.submit(_safe_run, avt.run_token_check, addr, ch)
        f_gas = ex.submit(_safe_run, amt.run_gas_oracle)
        f_ohlc = ex.submit(_safe_run, apt.run_crypto_ohlc, sym, "1h")
        tok = f_tok.result()
        tok_sym = ((tok.get("erc20") or {}).get("symbol") or "").strip() if isinstance(tok, dict) else ""
        f_yld = ex.submit(_safe_run, amt.run_defi_yields, ch, tok_sym, False, 500000, 8)
        gas = f_gas.result()
        ohlc = f_ohlc.result()
        yld = f_yld.result()

    return {
        "ok": True,
        "dossier_type": "full-token-dossier",
        "checked_at": _utc_now(),
        "chain": ch,
        "address": addr,
        "detected_symbol": tok_sym or None,
        "token_due_diligence": tok,
        "defi_yield_opportunities": yld,
        "market_technicals": ohlc,
        "evm_gas_oracle": gas,
    }


# ---------------------------------------------------------------------------
# 3. Full Company Dossier ($0.10): SEC EDGAR + GitHub + DNS + SSL
# ---------------------------------------------------------------------------
def run_full_company_dossier(ticker: str = "NVDA", domain: str = "nvidia.com", repo: str = "") -> dict:
    import agent_market_tools as amt
    import agent_parallel_tools as apt

    tk = str(ticker or "NVDA").strip().upper()
    dom = _extract_host(domain) if domain else ""
    rp = str(repo or "").strip()

    with ThreadPoolExecutor(max_workers=4) as ex:
        f_sec = ex.submit(_safe_run, apt.run_sec_edgar_search, tk, 6)
        f_dns = ex.submit(_safe_run, amt.run_dns_hygiene, dom) if dom else None
        f_ssl = ex.submit(_safe_run, apt.run_ssl_cert_audit, dom) if dom else None
        f_gh = ex.submit(_safe_run, apt.run_github_repo_intel, rp) if rp else None

        sec = f_sec.result()
        dns = f_dns.result() if f_dns else None
        ssl_info = f_ssl.result() if f_ssl else None
        gh = f_gh.result() if f_gh else None

    return {
        "ok": True,
        "dossier_type": "full-company-dossier",
        "checked_at": _utc_now(),
        "ticker": tk,
        "company_name": sec.get("company_name") if isinstance(sec, dict) else None,
        "domain": dom or None,
        "sec_edgar": sec,
        "dns_hygiene": dns,
        "ssl_certificate": ssl_info,
        "github_repo": gh,
    }


# ---------------------------------------------------------------------------
# 4. Full Wallet Dossier ($0.10): ENS + 5-Chain Wallet Balances + Gas Oracle
# ---------------------------------------------------------------------------
def run_full_wallet_dossier(target: str = "vitalik.eth", wallet_fn=None) -> dict:
    import agent_market_tools as amt
    import agent_parallel_tools as apt

    raw = str(target or "vitalik.eth").strip()
    ens = _safe_run(apt.run_ens_resolve, raw)
    resolved_addr = ens.get("address") if (isinstance(ens, dict) and ens.get("address")) else (raw if re.match(r"^0x[a-fA-F0-9]{40}$", raw) else "")

    with ThreadPoolExecutor(max_workers=2) as ex:
        f_gas = ex.submit(_safe_run, amt.run_gas_oracle)
        f_wal = ex.submit(_safe_run, wallet_fn, resolved_addr) if (wallet_fn and resolved_addr) else None
        gas = f_gas.result()
        wal = f_wal.result() if f_wal else None

    return {
        "ok": True,
        "dossier_type": "full-wallet-dossier",
        "checked_at": _utc_now(),
        "query": raw,
        "resolved_address": resolved_addr or None,
        "ens_identity": ens,
        "multichain_wallet": wal,
        "evm_gas_oracle": gas,
    }
