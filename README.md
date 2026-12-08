# AgentCore MCP Server (Quant, Bounties, Multi-Chain Wallet & Code Security)

Standby **Model Context Protocol (MCP)** server with Apify **Pay-Per-Event** monetization for AI agents (`Claude`, `Cursor`, `n8n`, `Make`) and developers.

## Included Tools
- `get_service_catalog` (free) — Capabilities and live x402 API directory.
- `paid_quant_feed` (`$0.01`/call) — Real-time cross-exchange ETH/BNB spread snapshot.
- `paid_bounty_feed` (`$0.01`/call) — Live open GitHub USDC & Superteam Earn bounties.
- `paid_wallet_intel` (`$0.01`/call) — 7-chain EVM native & USDC balance audit (Base, Ethereum, Arbitrum, Optimism, Polygon, BSC, Linea).
- `paid_web_intel` (`$0.01`/call) — Instant DuckDuckGo + Wikipedia JSON lookup.
- `paid_code_audit` (`$0.02`/call) — Static Python AST & secret-leak security scan.

## Standby Endpoint
Connect any MCP Streamable HTTP client to `/mcp`.
