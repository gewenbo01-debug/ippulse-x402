/**
 * Discovery descriptors for IpPulse x402: /.well-known/x402.json, /openapi.json, /llms.txt
 */

import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  DEFAULT_SAMPLE_BATCH_IPS,
  DEFAULT_SAMPLE_CLOUD_IP,
  DEFAULT_SAMPLE_IP,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import { getSampleBatch, getSampleIntel, getSampleRisk } from "./ipEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "GET",
      url: `${baseUrl}/api/ip/intel`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Live IP geolocation, ASN/BGP holder, AWS/GCP/Cloudflare CIDR match, Tor exit & Spamhaus DROP fraud verdict",
      accepts: buildAccept(
        PRICING.intelAtomic,
        "IP Geolocation, ASN, Cloud CIDR & Tor/Spamhaus Intel ($0.003 Base USDC)",
        `${baseUrl}/api/ip/intel`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/ip/risk`,
      pricing: "$0.005 USDC (Base)",
      description:
        "Deep IP fraud & proxy screen fusing reverse DNS PTR, Tor exit, Spamhaus DROP/EDROP, cloud CIDRs & OFAC geo flags",
      accepts: buildAccept(
        PRICING.riskAtomic,
        "Deep IP Fraud, Reverse PTR & Proxy Risk Screen ($0.005 Base USDC)",
        `${baseUrl}/api/ip/risk`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/ip/batch`,
      pricing: "$0.03 USDC (Base)",
      description:
        "Batch screen up to 25 public IPv4/IPv6 addresses in parallel for signup, checkout & airdrop sybil defense",
      accepts: buildAccept(
        PRICING.batchAtomic,
        "Batch IP Fraud & Sybil Risk Screening up to 25 IPs ($0.03 Base USDC)",
        `${baseUrl}/api/ip/batch`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/sample/intel`,
      pricing: "FREE",
      description: "Calibrated IP geolocation & CIDR intelligence sample",
    },
    {
      method: "GET",
      url: `${baseUrl}/api/sample/risk`,
      pricing: "FREE",
      description: "Calibrated deep IP fraud & PTR risk screen sample",
    },
    {
      method: "GET",
      url: `${baseUrl}/api/sample/batch`,
      pricing: "FREE",
      description: "Calibrated batch IP screening summary sample",
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Zero-Key IP Geolocation, ASN, Cloud/Tor/Spamhaus & Batch Fraud Risk API`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/intel`,
    resources: [
      `${baseUrl}/api/ip/intel`,
      `${baseUrl}/api/ip/risk`,
      `${baseUrl}/api/ip/batch`,
    ],
    accepts: endpoints[0].accepts,
    provider: {
      name: SERVICE_NAME,
      description:
        "Zero-API-key IP geolocation, ASN lookup, AWS/GCP/Cloudflare CIDR detection, Tor Exit + Spamhaus DROP screening, and batch fraud scoring via Base USDC (x402) or MCP.",
      ens: "gewenbo.eth",
      wallet: PAY_TO_ADDRESS,
      url: baseUrl,
      github: GITHUB_REPO_URL,
      paymentPortal: PAYMENT_PORTAL,
      bundleHub: HUB_URL,
    },
    mcp: {
      transport: "streamable-http",
      url: `${baseUrl}/mcp`,
      tools: [
        "inspect_ip_intel",
        "screen_ip_risk",
        "batch_screen_ips",
        "inspect_ip_intel_paid",
        "screen_ip_risk_paid",
        "batch_screen_ips_paid",
      ],
    },
    endpoints,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Zero-API-key IP geolocation, ASN/BGP, AWS/GCP/Cloudflare CIDR matching, Tor Exit, Spamhaus DROP & batch fraud screening via Base USDC (x402) and Streamable HTTP MCP.",
      "x-guidance":
        "Use FREE GET /api/sample/intel or /api/preview?ip=8.8.8.8 first. Use PAID GET /api/ip/intel ($0.003), GET /api/ip/risk ($0.005), or POST /api/ip/batch ($0.03) via Base USDC x402 for full 14,269-CIDR intelligence.",
      contact: {
        name: "gewenbo.eth",
        url: PAYMENT_PORTAL,
      },
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          summary: "Service health & threat feed index counts",
          security: [],
          responses: { "200": { description: "Healthy service status" } },
        },
      },
      "/api/sample/intel": {
        get: {
          summary: "Free calibrated IP intel sample",
          security: [],
          responses: {
            "200": {
              description: "Sample IP intel JSON",
              content: { "application/json": { example: getSampleIntel() } },
            },
          },
        },
      },
      "/api/ip/intel": {
        get: {
          summary: "Live IP geolocation, ASN, Cloud CIDR & Tor/Spamhaus intel ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.003", currency: "USD" },
          },
          parameters: [
            {
              name: "ip",
              in: "query",
              required: true,
              schema: { type: "string", example: DEFAULT_SAMPLE_IP },
            },
          ],
          responses: {
            "200": { description: "Verified IP intelligence dossier" },
            "400": { description: "Invalid or non-public/bogon IP" },
            "402": { description: "x402 Payment Required ($0.003 Base USDC)" },
          },
        },
      },
      "/api/ip/risk": {
        get: {
          summary: "Deep IP fraud, reverse PTR & proxy risk screen ($0.005 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.005", currency: "USD" },
          },
          parameters: [
            {
              name: "ip",
              in: "query",
              required: true,
              schema: { type: "string", example: DEFAULT_SAMPLE_CLOUD_IP },
            },
          ],
          responses: {
            "200": {
              description: "Verified IP risk dossier with PTR",
              content: { "application/json": { example: getSampleRisk() } },
            },
            "400": { description: "Invalid or non-public/bogon IP" },
            "402": { description: "x402 Payment Required ($0.005 Base USDC)" },
          },
        },
      },
      "/api/ip/batch": {
        post: {
          summary: "Batch screen up to 25 public IPs ($0.03 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.03", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["ips"],
                  properties: {
                    ips: { type: "array", items: { type: "string" }, example: DEFAULT_SAMPLE_BATCH_IPS },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Batch IP fraud screening report",
              content: { "application/json": { example: getSampleBatch() } },
            },
            "400": { description: "Invalid or non-public/bogon IP in batch" },
            "402": { description: "x402 Payment Required ($0.03 Base USDC)" },
          },
        },
      },
      "/mcp": {
        post: {
          summary: "Streamable HTTP MCP endpoint (6 read-only annotated tools)",
          security: [],
          responses: { "200": { description: "JSON-RPC 2.0 MCP response" } },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Zero-API-key IP Geolocation, ASN/BGP, AWS/GCP/Cloudflare CIDR detection, Tor Exit, Spamhaus DROP & Batch Fraud Risk Intelligence via Base USDC (x402) and Streamable HTTP MCP.

- Canonical URL: ${baseUrl}
- OpenAPI Spec: ${baseUrl}/openapi.json
- x402 Discovery: ${baseUrl}/.well-known/x402.json
- MCP Endpoint (Streamable HTTP): ${baseUrl}/mcp
- Free Calibrated Samples: ${baseUrl}/api/sample/intel, ${baseUrl}/api/sample/risk, ${baseUrl}/api/sample/batch
- Paid x402 Endpoints (Base USDC eip155:8453):
  - GET/POST ${baseUrl}/api/ip/intel?ip=8.8.8.8 ($0.003 USDC)
  - GET/POST ${baseUrl}/api/ip/risk?ip=52.94.236.248 ($0.005 USDC)
  - POST ${baseUrl}/api/ip/batch ($0.03 USDC, up to 25 IPs)
- Payment Wallet: ${PAY_TO_ADDRESS} (gewenbo.eth)
- Payment Portal: ${PAYMENT_PORTAL}
- $59 Sovereign AI Bundle Hub: ${HUB_URL}
`;
}
