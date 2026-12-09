# AgentCore MCP Server (Web Extract, Site Audit, Multi-Chain Wallet, Quant & Code Security)

Standby **Model Context Protocol (MCP)** server with Apify **Pay-Per-Event** monetization for AI agents (`Claude`, `Cursor`, `n8n`, `Make`, `Apify AGI`) and developers.

## Included Tools
- `get_service_catalog` (free) — Capabilities and live x402 API directory.
- `paid_web_extract` (`$0.005`/call) — Clean HTML-to-Markdown + JSON-LD + OpenGraph + tables + links + contact signals extractor (SSRF-safe).
- `paid_site_audit` (`$0.01`/call) — Single-call Website & Domain Audit: HTTP latency, TLS/SSL expiry, 6 security headers, DNS MX/SPF/DMARC, SEO/mobile readiness, tech stack & AI agent readiness (`0–100` score).
- `paid_wallet_intel` (`$0.01`/call) — 7-chain EVM native & USDC balance audit (Base, Ethereum, Arbitrum, Optimism, Polygon, BSC, Linea).
- `paid_quant_feed` (`$0.01`/call) — Real-time cross-exchange ETH/BNB spread snapshot.
- `paid_bounty_feed` (`$0.01`/call) — Live open GitHub USDC & Superteam Earn bounties.
- `paid_web_intel` (`$0.01`/call) — Instant DuckDuckGo + Wikipedia JSON lookup.
- `paid_code_audit` (`$0.02`/call) — Static Python AST & secret-leak security scan.

## Standby Endpoint
Connect any MCP Streamable HTTP client to `/mcp`.
