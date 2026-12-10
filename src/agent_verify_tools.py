#!/usr/bin/env python3
"""
agent_verify_tools.py - High-Demand x402 Verification & Blockchain Due-Diligence Tools
--------------------------------------------------------------------------------------
Pure Python stdlib (zero external deps), SSRF-safe, fast live endpoints for x402 / MCP:
1. run_bfsg_audit(url)             - Dedicated German BFSG (Section 14) / WCAG 2.1 AA audit
2. run_email_verify(email)         - Email syntax, disposable-domain, MX/SPF/DMARC & provider verify
3. run_token_check(address, chain) - Live EVM ERC-20 & EIP-1967 proxy due-diligence check
4. run_ip_intel(target)            - Public IP/Domain DNS, rDNS, RDAP ASN/Org/Country/Cloud intel
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

from agent_web_tools import SSL_CTX, USER_AGENT, _doh_query, _is_public_ip, run_site_audit

EMAIL_SYNTAX_RE = re.compile(r"^[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,24}$")
EVM_ADDR_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "guerrillamail.org", "guerrillamail.net",
    "10minutemail.com", "10minutemail.net", "tempmail.com", "temp-mail.org", "temp-mail.io",
    "yopmail.com", "yopmail.fr", "yopmail.net", "trashmail.com", "trashmail.de",
    "sharklasers.com", "grr.la", "getnada.com", "nada.email", "dispostable.com",
    "maildrop.cc", "throwawaymail.com", "fakeinbox.com", "getairmail.com", "mohmal.com",
    "mintemail.com", "mailnesia.com", "mytemp.email", "emailondeck.com", "burnermail.io",
    "dropmail.me", "inboxkitten.com", "mailcatch.com", "spambog.com", "spamgourmet.com",
    "spam4.me", "tmail.ws", "tmpmail.org", "tmpmail.net", "moakt.com", "harakirimail.com",
    "discard.email", "mailtemp.info", "instantemailaddress.com", "trashmail.net",
    "byom.de", "wegwerfemail.de", "trash-mail.de", "muellmail.com", "0-mail.com",
}

ROLE_PREFIXES = {
    "info", "support", "admin", "sales", "contact", "hello", "hallo", "kontakt",
    "noreply", "no-reply", "postmaster", "abuse", "billing", "office", "team", "help",
}

EVM_CHAINS = {
    "base": ("https://mainnet.base.org", "https://base-rpc.publicnode.com", 8453),
    "ethereum": ("https://ethereum-rpc.publicnode.com", "https://eth.llamarpc.com", 1),
    "arbitrum": ("https://arb1.arbitrum.io/rpc", "https://arbitrum-one-rpc.publicnode.com", 42161),
    "optimism": ("https://mainnet.optimism.io", "https://optimism-rpc.publicnode.com", 10),
    "polygon": ("https://polygon-bor-rpc.publicnode.com", "https://polygon-rpc.com", 137),
    "bsc": ("https://bsc-rpc.publicnode.com", "https://bsc-dataseed.binance.org", 56),
}

EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_bfsg_audit(url: str) -> dict:
    """Dedicated German BFSG (Section 14 / Anlage 3) & WCAG 2.1 AA Accessibility Audit."""
    target = (url or "").strip() or "https://example.com"
    full = run_site_audit(target)
    if not full.get("ok"):
        return full
    bfsg = full.get("bfsg_accessibility") or {}
    seo = full.get("seo_mobile") or {}
    return {
        "ok": True,
        "audited_at": _utc_now(),
        "url": full.get("final_url"),
        "host": full.get("host"),
        "bfsg_score": bfsg.get("bfsg_score"),
        "bfsg_risk": bfsg.get("bfsg_risk"),
        "technical_score": full.get("score"),
        "legal_basis": "BFSG (Barrierefreiheitsstaerkungsgesetz) Section 14 / Anlage 3 + WCAG 2.1 AA / EN 301 549",
        "checks": {
            "html_lang": bfsg.get("html_lang"),
            "has_accessibility_statement_link": bfsg.get("has_accessibility_statement_link"),
            "has_impressum_link": bfsg.get("has_impressum_link"),
            "has_privacy_link": bfsg.get("has_privacy_link"),
            "has_main_landmark": bfsg.get("has_main_landmark"),
            "has_skip_link": bfsg.get("has_skip_link"),
            "viewport_mobile_ready": seo.get("viewport_mobile_ready"),
            "h1_count": seo.get("h1_count"),
            "images_total": bfsg.get("images_total"),
            "images_missing_alt": bfsg.get("images_missing_alt"),
            "inputs_total": bfsg.get("inputs_total"),
            "inputs_unlabeled": bfsg.get("inputs_unlabeled"),
            "empty_buttons": bfsg.get("empty_buttons"),
            "empty_links": bfsg.get("empty_links"),
        },
        "issues_count": bfsg.get("issues_count", 0),
        "issues": bfsg.get("issues") or [],
        "tech_stack": full.get("tech_stack") or [],
    }


def _detect_mail_provider(mx_records: list[str]) -> str:
    joined = " ".join(mx_records).lower()
    providers = [
        ("Google Workspace / Gmail", ("google.com", "googlemail.com", "smtp.google")),
        ("Microsoft 365 / Outlook", ("protection.outlook.com", "mail.eo.outlook.com")),
        ("Proton Mail", ("protonmail.ch", "proton.me")),
        ("Zoho Mail", ("zoho.com", "zoho.eu")),
        ("Cloudflare Email Routing", ("mx.cloudflare.net",)),
        ("IONOS / 1&1", ("ionos.de", "ionos.com", "kundenserver.de")),
        ("Strato", ("rzone.de",)),
        ("Hetzner", ("your-server.de", "hetzner")),
        ("Fastmail", ("messagingengine.com",)),
        ("Mimecast", ("mimecast.com",)),
        ("Proofpoint", ("pphosted.com",)),
    ]
    for label, needles in providers:
        if any(n in joined for n in needles):
            return label
    return "Custom / Self-Hosted MX" if mx_records else "None"


def run_email_verify(email: str) -> dict:
    """Verify email syntax, disposable/role status, live MX/SPF/DMARC DNS & deliverability score."""
    raw = (email or "").strip() or "info@cloudflare.com"
    syntax_valid = bool(EMAIL_SYNTAX_RE.match(raw))
    if not syntax_valid:
        return {
            "ok": True,
            "checked_at": _utc_now(),
            "email": raw,
            "syntax_valid": False,
            "verdict": "invalid_syntax",
            "deliverability_score": 0,
            "reason": "Email fails RFC-style syntax validation",
        }
    local, domain = raw.rsplit("@", 1)
    domain_l = domain.lower()
    local_l = local.lower()
    is_disposable = domain_l in DISPOSABLE_DOMAINS
    is_role = local_l in ROLE_PREFIXES

    mx = _doh_query(domain_l, "MX")
    txt = _doh_query(domain_l, "TXT")
    dmarc = _doh_query(f"_dmarc.{domain_l}", "TXT")
    spf_recs = [t for t in txt if "v=spf1" in t.lower()]
    dmarc_recs = [t for t in dmarc if "v=dmarc1" in t.lower()]
    has_mx = len(mx) > 0
    has_spf = len(spf_recs) > 0
    has_dmarc = len(dmarc_recs) > 0
    dmarc_policy = None
    if dmarc_recs:
        m = re.search(r"\bp=(none|quarantine|reject)\b", dmarc_recs[0], re.I)
        if m:
            dmarc_policy = m.group(1).lower()

    score = 100
    risks: list[str] = []
    if is_disposable:
        score -= 70
        risks.append("Disposable / temporary email provider")
    if not has_mx:
        score -= 60
        risks.append("No DNS MX records found (cannot receive email)")
    if not has_spf:
        score -= 12
        risks.append("Missing SPF TXT record")
    if not has_dmarc:
        score -= 15
        risks.append("Missing DMARC TXT record (_dmarc)")
    elif dmarc_policy == "none":
        score -= 5
        risks.append("DMARC policy is monitoring-only (p=none)")
    if is_role:
        score -= 5
        risks.append("Role-based inbox (shared/generic address)")
    score = max(0, min(100, score))

    if is_disposable:
        verdict = "disposable"
    elif not has_mx:
        verdict = "undeliverable_no_mx"
    elif score >= 80:
        verdict = "deliverable_strong"
    else:
        verdict = "deliverable_with_risks"

    return {
        "ok": True,
        "checked_at": _utc_now(),
        "email": raw,
        "domain": domain_l,
        "syntax_valid": True,
        "is_disposable": is_disposable,
        "is_role_account": is_role,
        "mail_provider": _detect_mail_provider(mx),
        "dns": {
            "has_mx": has_mx,
            "mx_records": mx[:6],
            "has_spf": has_spf,
            "spf_record": spf_recs[0][:240] if spf_recs else None,
            "has_dmarc": has_dmarc,
            "dmarc_policy": dmarc_policy,
            "dmarc_record": dmarc_recs[0][:240] if dmarc_recs else None,
        },
        "deliverability_score": score,
        "verdict": verdict,
        "risks": risks,
    }


def _rpc_call(chain: str, method: str, params: list) -> tuple[bool, str | None, str | None]:
    rpcs = EVM_CHAINS.get(chain)
    if not rpcs:
        return False, None, f"Unsupported chain: {chain}"
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    last_err = "RPC failed"
    for url in rpcs[:2]:
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8, context=SSL_CTX) as r:
                d = json.loads(r.read().decode("utf-8", "ignore"))
            if "result" in d and d["result"] is not None:
                return True, str(d["result"]), None
            last_err = str(d.get("error") or "empty result")
        except Exception as e:
            last_err = str(e)
    return False, None, last_err


def _decode_abi_string(hex_data: str | None) -> str | None:
    if not hex_data or not hex_data.startswith("0x") or len(hex_data) <= 2:
        return None
    raw = bytes.fromhex(hex_data[2:])
    if len(raw) == 32:
        txt = raw.rstrip(b"\x00").decode("utf-8", "ignore").strip()
        return txt or None
    if len(raw) >= 64:
        try:
            offset = int.from_bytes(raw[0:32], "big")
            if offset + 32 <= len(raw):
                length = int.from_bytes(raw[offset:offset + 32], "big")
                if 0 < length <= 256 and offset + 32 + length <= len(raw):
                    return raw[offset + 32:offset + 32 + length].decode("utf-8", "ignore").strip() or None
        except Exception:
            pass
    return None


def _decode_uint(hex_data: str | None) -> int | None:
    if not hex_data or not hex_data.startswith("0x") or len(hex_data) <= 2:
        return None
    try:
        return int(hex_data, 16)
    except Exception:
        return None


def _decode_addr(hex_data: str | None) -> str | None:
    if not hex_data or not hex_data.startswith("0x") or len(hex_data) < 42:
        return None
    addr = "0x" + hex_data[-40:].lower()
    return None if addr == "0x" + "0" * 40 else addr


def run_token_check(address: str, chain: str = "base") -> dict:
    """Live EVM ERC-20 token & EIP-1967 proxy contract due-diligence check."""
    addr = (address or "").strip() or "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    ch = (chain or "base").strip().lower()
    if ch not in EVM_CHAINS:
        ch = "base"
    if not EVM_ADDR_RE.match(addr):
        return {"ok": False, "error": "Invalid 0x EVM contract address (expected 42 hex chars)"}

    ok_code, code_hex, err = _rpc_call(ch, "eth_getCode", [addr, "latest"])
    if not ok_code:
        return {"ok": False, "error": f"RPC error on {ch}: {err}"}

    bytecode_bytes = max(0, (len(code_hex or "0x") - 2) // 2)
    is_contract = bytecode_bytes > 0
    if not is_contract:
        return {
            "ok": True,
            "checked_at": _utc_now(),
            "chain": ch,
            "chain_id": EVM_CHAINS[ch][2],
            "address": addr,
            "is_contract": False,
            "bytecode_bytes": 0,
            "risk_signals": ["Address is an EOA (no contract bytecode deployed on this chain)"],
        }

    def eth_call(selector: str) -> str | None:
        ok, res, _ = _rpc_call(ch, "eth_call", [{"to": addr, "data": selector}, "latest"])
        return res if ok else None

    name = _decode_abi_string(eth_call("0x06fdde03"))        # name()
    symbol = _decode_abi_string(eth_call("0x95d89b41"))      # symbol()
    decimals = _decode_uint(eth_call("0x313ce567"))          # decimals()
    total_raw = _decode_uint(eth_call("0x18160ddd"))         # totalSupply()
    owner = _decode_addr(eth_call("0x8da5cb5b"))             # owner()
    paused_raw = _decode_uint(eth_call("0x5c975abb"))        # paused()

    ok_impl, impl_hex, _ = _rpc_call(ch, "eth_getStorageAt", [addr, EIP1967_IMPL_SLOT, "latest"])
    ok_adm, adm_hex, _ = _rpc_call(ch, "eth_getStorageAt", [addr, EIP1967_ADMIN_SLOT, "latest"])
    impl_addr = _decode_addr(impl_hex) if ok_impl else None
    proxy_admin = _decode_addr(adm_hex) if ok_adm else None
    is_proxy = bool(impl_addr)

    total_formatted = None
    if total_raw is not None and decimals is not None and 0 <= decimals <= 36:
        total_formatted = round(total_raw / (10 ** decimals), 4)

    risks: list[str] = []
    if is_proxy:
        risks.append(f"Upgradeable EIP-1967 proxy detected (implementation: {impl_addr})")
    if owner:
        risks.append(f"Active owner() address present: {owner}")
    if paused_raw == 1:
        risks.append("Contract reports paused() == true")
    if bytecode_bytes < 100 and not is_proxy:
        risks.append(f"Very small bytecode ({bytecode_bytes} bytes) — possible minimal proxy/clone")
    if name is None and symbol is None:
        risks.append("Missing standard ERC-20 name()/symbol() responses")

    return {
        "ok": True,
        "checked_at": _utc_now(),
        "chain": ch,
        "chain_id": EVM_CHAINS[ch][2],
        "address": addr,
        "is_contract": True,
        "bytecode_bytes": bytecode_bytes,
        "erc20": {
            "name": name,
            "symbol": symbol,
            "decimals": decimals,
            "total_supply_raw": str(total_raw) if total_raw is not None else None,
            "total_supply_formatted": total_formatted,
        },
        "governance_proxy": {
            "is_eip1967_proxy": is_proxy,
            "implementation": impl_addr,
            "proxy_admin": proxy_admin,
            "owner": owner,
            "paused": bool(paused_raw == 1) if paused_raw in (0, 1) else None,
        },
        "risk_signals_count": len(risks),
        "risk_signals": risks,
    }


def _detect_cloud_org(text: str) -> str | None:
    tl = text.lower()
    for label, needles in (
        ("Cloudflare", ("cloudflare",)),
        ("Google Cloud", ("google llc", "google cloud", "1e100.net")),
        ("Amazon AWS", ("amazon", "amazonaws")),
        ("Microsoft Azure", ("microsoft", "azure")),
        ("Hetzner", ("hetzner",)),
        ("DigitalOcean", ("digitalocean",)),
        ("OVHcloud", ("ovh",)),
        ("Fastly", ("fastly",)),
        ("Akamai / Linode", ("akamai", "linode")),
    ):
        if any(n in tl for n in needles):
            return label
    return None


def run_ip_intel(target: str) -> dict:
    """Public IP or domain DNS, reverse-DNS, RDAP network/org/country & cloud-provider lookup."""
    raw = (target or "").strip() or "1.1.1.1"
    raw = re.sub(r"^https?://", "", raw, flags=re.I).split("/")[0].split(":")[0].strip()
    if not raw:
        return {"ok": False, "error": "target IP or domain is required"}

    resolved_ips: list[str] = []
    ip_str: str | None = None
    try:
        ipaddress.ip_address(raw)
        ip_str = raw
        resolved_ips = [raw]
    except ValueError:
        try:
            infos = socket.getaddrinfo(raw, None)
            resolved_ips = sorted({info[4][0] for info in infos if info and info[4]})
            if not resolved_ips:
                return {"ok": False, "error": f"Could not resolve host: {raw}"}
            ip_str = next((ip for ip in resolved_ips if ":" not in ip), resolved_ips[0])
        except Exception as e:
            return {"ok": False, "error": f"DNS resolution failed for {raw}: {e}"}

    if not _is_public_ip(ip_str):
        return {"ok": False, "error": "Private, loopback, or reserved IP addresses are blocked (SSRF protection)"}

    rdns = None
    try:
        rdns = socket.gethostbyaddr(ip_str)[0]
    except Exception:
        pass

    rdap_data: dict = {}
    try:
        req = urllib.request.Request(
            f"https://rdap.org/ip/{urllib.parse.quote(ip_str)}",
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": USER_AGENT},
        )
        with urllib.request.urlopen(req, timeout=8, context=SSL_CTX) as r:
            rdap_data = json.loads(r.read().decode("utf-8", "ignore"))
    except Exception:
        rdap_data = {}

    org_names: list[str] = []
    for ent in (rdap_data.get("entities") or []):
        if isinstance(ent, dict):
            vc = ent.get("vcardArray")
            if isinstance(vc, list) and len(vc) > 1 and isinstance(vc[1], list):
                for item in vc[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        org_names.append(str(item[3]))
            if ent.get("handle"):
                org_names.append(str(ent["handle"]))
    net_name = rdap_data.get("name")
    country = rdap_data.get("country")
    cidr = None
    cidrs = rdap_data.get("cidr0_cidrs") or []
    if cidrs and isinstance(cidrs[0], dict):
        pfx = cidrs[0].get("v4prefix") or cidrs[0].get("v6prefix")
        ln = cidrs[0].get("length")
        if pfx and ln is not None:
            cidr = f"{pfx}/{ln}"
    if not cidr and rdap_data.get("startAddress") and rdap_data.get("endAddress"):
        cidr = f"{rdap_data['startAddress']} - {rdap_data['endAddress']}"

    combined_txt = " ".join([str(net_name or ""), str(rdns or ""), *org_names])
    cloud_provider = _detect_cloud_org(combined_txt)

    return {
        "ok": True,
        "checked_at": _utc_now(),
        "target": raw,
        "ip": ip_str,
        "all_ips": resolved_ips[:8],
        "reverse_dns": rdns,
        "network": {
            "name": net_name,
            "handle": rdap_data.get("handle"),
            "country": country,
            "range": cidr,
            "type": rdap_data.get("type"),
            "organizations": list(dict.fromkeys(org_names))[:5],
        },
        "cloud_or_cdn_provider": cloud_provider,
        "is_cloud_or_cdn": bool(cloud_provider),
    }
