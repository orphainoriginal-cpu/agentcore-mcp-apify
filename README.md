# AgentCore — 35 Live AI, Solana, Web3, DeFi, SEC & Audit Tools (Standby MCP Server v1.3)

Instant, zero-API-key **Streamable HTTP MCP server** for **Claude, Cursor, Windsurf, n8n, LangChain, CrewAI, and Apify AI Agents** — bundling **35 real-time tools** across Solana RugCheck & wallet intelligence, trending Base/Solana tokens, web extraction, security/compliance audits, crypto/DeFi markets, SEC filings, and **5 All-in-One composite dossiers**.

Pay strictly **per successful tool call** (Apify Pay-Per-Event — USD / card) or call the exact same 35 tools permissionlessly via **HTTP 402 (x402)** on Base, Solana, Polygon, Arbitrum, Optimism, Avalanche & Monad USDC at [`https://agent-core-m4wc52nfaq-ey.a.run.app/offer`](https://agent-core-m4wc52nfaq-ey.a.run.app/offer).

---

## All 35 Live MCP Tools

### All-in-One Composite Dossiers (`$0.10 / call`)
| Tool | What It Combines in One Call |
|---|---|
| `paid_full_solana_dossier` | Live Solana SPL token RugCheck safety + DexScreener liquidity/volume + Solana priority fee oracle + trending Solana tokens (+ optional wallet check) |
| `paid_full_domain_dossier` | Live DNS/SPF/DMARC/DNSSEC hygiene + deep TLS/SSL handshake + full Site Audit + SEO + EU BFSG / WCAG 2.1 AA accessibility audit |
| `paid_full_token_dossier` | DexScreener live liquidity/volume + GoPlus honeypot/buy-sell tax risk + DeFiLlama yields + multi-chain gas + OHLC volatility |
| `paid_full_company_dossier` | Live U.S. SEC EDGAR 10-K/10-Q/8-K filings + domain/SSL/DNS website audit + GitHub repository health |
| `paid_full_wallet_dossier` | ENS forward/reverse resolution + 8-chain EVM & USDC balances + live gas oracle |

### Solana-Native & Trending Crypto Intelligence (`$0.001 – $0.01 / call`)
- `paid_solana_wallet_intel` (`$0.005`) — Live Solana Mainnet SOL balance, SPL tokens, USDC & recent signatures
- `paid_solana_token_intel` (`$0.01`) — Live Solana SPL token RugCheck risk report + DexScreener liquidity, 24h volume & price action
- `paid_solana_fee_oracle` (`$0.001`) — Real-time Solana priority fees (p50/p75/p95 micro-lamports), slot & epoch telemetry
- `paid_base_token_trending` (`$0.005`) — Live trending & boosted tokens on Base and Solana via DexScreener

### Web, Compliance, DNS & Security (`$0.005 – $0.02 / call`)
- `paid_web_extract` (`$0.005`) — Clean LLM-ready Markdown, JSON-LD, tables, metadata, links & contact signals
- `paid_site_audit` (`$0.01`) — Latency, TLS expiry, security headers, DNS, SEO/mobile, tech stack & AI readiness (0–100 score)
- `paid_bfsg_audit` (`$0.02`) — German BFSG / EU Accessibility Act & WCAG 2.1 AA live compliance scanner
- `paid_dns_hygiene` (`$0.005`) — A/AAAA/MX/NS/TXT, SPF, DMARC, CAA & DNSSEC audit (0–100 score)
- `paid_ssl_cert_audit` (`$0.02`) — Deep TLS certificate chain, SANs, issuer, cipher & expiry countdown
- `paid_email_verify` (`$0.005`) — Email syntax, disposable-domain check, MX, SPF & DMARC deliverability
- `paid_ip_intel` (`$0.005`) — IP geolocation, ASN, ISP & network context
- `paid_code_audit` (`$0.02`) — Python AST syntax check & hardcoded API-key/secret leak scanner
- `paid_summarize` (`$0.01`) — URL/text extractive bullet summary

### Crypto, DeFi, Markets & Public Equities (`$0.005 – $0.02 / call`)
- `paid_defi_yields` (`$0.005`) — Live DeFiLlama multi-chain & stablecoin APY/TVL pools
- `paid_polymarket_intel` (`$0.01`) — Live Polymarket prediction odds, volume & liquidity
- `paid_token_check` (`$0.01`) — ERC-20 & Solana token honeypot, tax & DEX liquidity scan
- `paid_wallet_intel` (`$0.01`) — 8-chain EVM native & USDC balance audit (Base, Ethereum, Arbitrum, Optimism, Polygon, Avalanche, BSC, Linea)
- `paid_gas_oracle` (`$0.005`) — Live multi-chain EVM gas prices & fee estimates
- `paid_crypto_ohlc` (`$0.02`) — Live OHLC candlesticks, VWAP & realized volatility
- `paid_quant_feed` (`$0.01`) — Cross-exchange orderbook spreads (Binance, Coinbase, Kraken)
- `paid_fx_rates` (`$0.01`) — Live multi-currency fiat FX rates & conversions
- `paid_ens_resolve` (`$0.02`) — ENS forward/reverse & profile record lookup
- `paid_sec_edgar_search` (`$0.02`) — Live SEC EDGAR 10-K/10-Q/8-K filings by stock ticker

### Developer, Tech & Discovery (`Free – $0.02 / call`)
- `get_service_catalog` (`Free`) — Full 35-tool catalog & direct x402 rails
- `paid_github_repo_intel` (`$0.02`) — Repo stars, issues, license & release cadence
- `paid_package_intel` (`$0.02`) — Live npm & PyPI metadata & downloads
- `paid_hackernews_pulse` (`$0.01`) — Real-time Hacker News tech trend search
- `paid_bounty_feed` (`$0.01`) — Open USDC GitHub & Web3 bounties
- `paid_web_intel` (`$0.01`) — Live DuckDuckGo + Wikipedia entity search
- `paid_weather_air` (`$0.005`) — Real-time global weather & AQI air quality

---

## Connect via MCP (Claude, Cursor, Windsurf, n8n)

### Option 1: Apify Standby MCP (USD / Card Pay-Per-Event)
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

### Option 2: Direct Permissionless x402 MCP (Base / Solana / Polygon USDC)
```json
{
  "mcpServers": {
    "agentcore-x402": {
      "url": "https://agent-core-m4wc52nfaq-ey.a.run.app/mcp"
    }
  }
}
```

- **Official MCP Registry ID:** `io.github.orphainoriginal-cpu/agentcore-x402-mcp`
- **Machine-Readable Catalog (`llms.txt`):** `https://agent-core-m4wc52nfaq-ey.a.run.app/llms.txt`
- **x402scan Server Page (70/70 resources):** `https://www.x402scan.com/server/635fccca-557b-4552-8e58-447571148019`
