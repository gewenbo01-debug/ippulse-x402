# IpPulse x402

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-ippulse-x402-6aa363ab/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-ippulse-x402-6aa363ab)

Zero-API-key IP Geolocation, ASN/BGP, AWS/GCP/Cloudflare CIDR detection, Tor Exit, Spamhaus DROP/EDROP & Batch Fraud Risk Intelligence via Base USDC (x402), Streamable HTTP MCP, CLI, and a self-hostable $19 Fraud Shield Kit.

## Links

- **Live:** [ippulse.psyverse.fun](https://ippulse.psyverse.fun)
- **OpenAPI:** [ippulse.psyverse.fun/openapi.json](https://ippulse.psyverse.fun/openapi.json)
- **x402 Discovery:** [ippulse.psyverse.fun/.well-known/x402.json](https://ippulse.psyverse.fun/.well-known/x402.json)
- **MCP Endpoint:** `https://ippulse.psyverse.fun/mcp`
- **Glama Connector:** [glama.ai/mcp/connectors/io.github.gewenbo01-debug/ippulse-x402](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/ippulse-x402)
- **Payment Portal:** [psyverse.fun/payment](https://psyverse.fun/payment)
- **Sovereign AI Bundle ($59):** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)

## Paid x402 Endpoints (Base Mainnet USDC)

| Route | Price | Description |
| --- | --- | --- |
| `GET/POST /api/ip/intel` | `$0.003` | Live IP geolocation, ASN holder, cloud CIDR & Tor/Spamhaus check |
| `GET/POST /api/ip/risk` | `$0.005` | Deep fraud & proxy risk screen with reverse PTR & OFAC geo flags |
| `POST /api/ip/batch` | `$0.03` | Parallel fraud & sybil screening for up to 25 public IPs |

## CLI / Local stdio MCP

```bash
npx -y github:gewenbo01-debug/ippulse-x402 --ip 8.8.8.8
npx -y github:gewenbo01-debug/ippulse-x402 --risk 52.94.236.248
npx -y github:gewenbo01-debug/ippulse-x402 --batch 8.8.8.8,1.1.1.1
npx -y github:gewenbo01-debug/ippulse-x402 --stdio
```
