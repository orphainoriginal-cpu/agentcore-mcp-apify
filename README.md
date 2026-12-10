# AgentCore MCP Server — Web Extract, Website Audit, Multi-Chain Wallet & Code Security

A fast, zero-bloat **Standby Model Context Protocol (MCP)** server with transparent **Apify Pay-Per-Event** pricing. Built for autonomous AI agents and developer workflows (**Claude Desktop, Cursor, Windsurf, Cline, n8n, Make, LangChain, CrewAI, Apify AGI**).

Connect once over **Streamable HTTP (`/mcp`)** and give your AI agent **8 production-ready tools** with no extra API keys required.

---

## Why Use AgentCore MCP Server?

- **Instant Standby Response:** Always-warm HTTP MCP endpoint (`/mcp`) with sub-second cold/warm responses — no Actor boot wait per call.
- **Pay Only Per Tool Call:** Free service catalog discovery + transparent micro-pricing (`$0.005` – `$0.02` per call). Zero monthly subscription lock-in.
- **SSRF-Safe & Structured JSON:** Every tool returns clean, LLM-ready Markdown or structured JSON engineered for low token overhead and reliable downstream automation.
- **All-in-One Agent Utility Belt:** Combine clean web scraping/Markdown extraction, full technical SEO/TLS/DMARC website audits, 7-chain EVM wallet checks, live crypto spreads, and static Python security audits in one MCP connection.

---

## Included MCP Tools & Pay-Per-Event Pricing

| Tool Name | Billing Event | Price (USD) | What It Returns |
|---|---|---:|---|
| `get_service_catalog` | *(Free)* | **$0.000** | Live capabilities, tool schemas & x402 API directory |
| `paid_web_extract` | `web-extract` | **$0.005** | Clean HTML-to-Markdown, JSON-LD, OpenGraph, headings, tables, links & public contact signals (SSRF-safe) |
| `paid_site_audit` | `tool-call` | **$0.010** | Full 0–100 Website & **BFSG / WCAG 2.1 AA Accessibility Audit**: HTTP latency, TLS/SSL expiry, 6 security headers (HSTS/CSP/XFO), DNS MX/SPF/DMARC, missing `alt`-texts, unlabeled forms, accessibility statement check, SEO & tech stack |
| `paid_wallet_intel` | `tool-call` | **$0.010** | Multi-chain EVM native & USDC balance + gas readiness across 7 chains (Base, Ethereum, Arbitrum, Optimism, Polygon, BSC, Linea) |
| `paid_quant_feed` | `tool-call` | **$0.010** | Real-time cross-exchange crypto bid/ask spread snapshot |
| `paid_bounty_feed` | `tool-call` | **$0.010** | Curated open GitHub USDC & developer bounties |
| `paid_web_intel` | `tool-call` | **$0.010** | Fast DuckDuckGo + Wikipedia structured knowledge lookup |
| `paid_code_audit` | `code-audit` | **$0.020** | Static Python AST vulnerability & leaked-secret scanner (API keys, unsafe calls, risky patterns) |

---

## Popular Use Cases

1. **AI Research & RAG Pipelines (`paid_web_extract`):** Convert messy web pages into clean LLM-ready Markdown plus structured JSON-LD product/company metadata and HTML tables for `$0.005` per page.
2. **Automated Website Security, SEO & Email Deliverability Audits (`paid_site_audit`):** Audit client or prospect domains in a single call — detect missing SPF/DMARC records, missing security headers, slow TTFB, broken mobile viewports, or expiring TLS certificates.
3. **Web3 / Agent Treasury Monitoring (`paid_wallet_intel`):** Check native gas and USDC balances across Base, Ethereum, Arbitrum, Optimism, Polygon, BSC, and Linea in one tool call.
4. **Pre-Commit & PR Code Security Guardrails (`paid_code_audit`):** Catch hardcoded OpenAI/GitHub/AWS/Google keys and unsafe Python AST calls before shipping code.

---

## Quick Start — Connect via MCP (Streamable HTTP)

### Standby MCP Endpoint
```text
https://agentcore--agent-core-mcp-apify.apify.actor/mcp
```
Pass your Apify API token via `Authorization: Bearer <APIFY_TOKEN>`.

### Claude Desktop / Cursor / Windsurf (`mcpServers`)
```json
{
  "mcpServers": {
    "agentcore": {
      "url": "https://agentcore--agent-core-mcp-apify.apify.actor/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_TOKEN"
      }
    }
  }
}
```

### Direct JSON-RPC Example (`paid_site_audit`)
```bash
curl -X POST "https://agentcore--agent-core-mcp-apify.apify.actor/mcp" \
  -H "Authorization: Bearer YOUR_APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "paid_site_audit",
      "arguments": { "url": "https://example.com" }
    }
  }'
```

---

## Example Output (`paid_site_audit`)

```json
{
  "ok": true,
  "host": "example.com",
  "score": 84,
  "grade": "B",
  "latency_ms": 214.6,
  "tls": { "ok": true, "days_remaining": 62 },
  "dns_email": { "has_mx": true, "has_spf": true, "has_dmarc": false },
  "security_headers": {
    "present": ["strict-transport-security", "content-security-policy"],
    "missing": ["referrer-policy", "permissions-policy"]
  },
  "tech_stack": ["Cloudflare", "Shopify"],
  "issues": [
    { "severity": "medium", "title": "Email auth incomplete (SPF=True, DMARC=False)" }
  ]
}
```

---

## Direct x402 API (Base Mainnet USDC)

Prefer autonomous crypto micropayments without an Apify account? The same endpoints are also available directly via **x402 v2 (`extensions.bazaar`)** on Base Mainnet USDC:
- **Discovery:** `https://agent-core-m4wc52nfaq-ey.a.run.app/.well-known/x402`
- **OpenAPI Spec:** `https://agent-core-m4wc52nfaq-ey.a.run.app/openapi.json`
- **A2A Agent Card:** `https://agent-core-m4wc52nfaq-ey.a.run.app/.well-known/agent-card.json`

---

## FAQ

**Does `paid_web_extract` work on private/internal IPs?**
No. Built-in SSRF protection blocks private, loopback, link-local, and cloud metadata IP ranges.

**How does billing work?**
Discovery (`tools/list`, `get_service_catalog`) is free. Paid tools emit a single Apify Pay-Per-Event charge (`web-extract`, `tool-call`, or `code-audit`) only on successful tool execution.
