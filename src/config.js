/**
 * Core configuration for IpPulse x402.
 */

export const SERVICE_ID = "ippulse-x402";
export const SERVICE_NAME = "IpPulse x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://ippulse.psyverse.fun";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/ippulse-x402";
export const GLAMA_CONNECTOR_URL =
  "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/ippulse-x402";
export const GLAMA_BADGE_URL =
  "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/ippulse-x402/badges/score.svg";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";

export const LICENSE_SIGNING_SECRET =
  process.env.IPPULSE_LICENSE_SECRET || "ippulse-x402-fraud-shield-kit-secret-2026";

export const PRICING = {
  intelAtomic: "3000", // $0.003 USDC on Base
  riskAtomic: "5000", // $0.005 USDC on Base
  batchAtomic: "30000", // $0.03 USDC on Base (up to 25 IPs)
  kitUsd: 19,
  kitAtomic: 19_000_000,
};

export const DEFAULT_SAMPLE_IP = "8.8.8.8";
export const DEFAULT_SAMPLE_CLOUD_IP = "52.94.236.248";
export const DEFAULT_SAMPLE_BATCH_IPS = ["8.8.8.8", "1.1.1.1", "52.94.236.248"];

export const OFAC_HIGH_RISK_COUNTRIES = new Set(["CU", "IR", "KP", "SY", "BY", "RU"]);

export const EVM_PAYMENT_CHAINS = {
  base: {
    name: "Base Mainnet",
    chainId: 8453,
    rpcUrl: "https://mainnet.base.org",
    rpcUrls: [
      "https://mainnet.base.org",
      "https://base-rpc.publicnode.com",
      "https://1rpc.io/base",
    ],
    tokens: {
      USDC: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6 },
    },
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    name: "Arbitrum One",
    chainId: 42161,
    rpcUrl: "https://arb1.arbitrum.io/rpc",
    rpcUrls: [
      "https://arb1.arbitrum.io/rpc",
      "https://arbitrum-one-rpc.publicnode.com",
      "https://1rpc.io/arb",
    ],
    tokens: {
      USDC: { address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6 },
      USDT: { address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6 },
    },
    explorer: "https://arbiscan.io/tx/",
  },
  optimism: {
    name: "Optimism",
    chainId: 10,
    rpcUrl: "https://mainnet.optimism.io",
    rpcUrls: [
      "https://mainnet.optimism.io",
      "https://optimism-rpc.publicnode.com",
      "https://1rpc.io/op",
    ],
    tokens: {
      USDC: { address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", decimals: 6 },
      USDT: { address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", decimals: 6 },
    },
    explorer: "https://optimistic.etherscan.io/tx/",
  },
  polygon: {
    name: "Polygon PoS",
    chainId: 137,
    rpcUrl: "https://polygon-bor-rpc.publicnode.com",
    rpcUrls: [
      "https://polygon-bor-rpc.publicnode.com",
      "https://1rpc.io/matic",
      "https://polygon-rpc.com",
    ],
    tokens: {
      USDC: { address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", decimals: 6 },
      USDT: { address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", decimals: 6 },
    },
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    name: "Ethereum Mainnet",
    chainId: 1,
    rpcUrl: "https://ethereum-rpc.publicnode.com",
    rpcUrls: [
      "https://ethereum-rpc.publicnode.com",
      "https://1rpc.io/eth",
      "https://cloudflare-eth.com",
    ],
    tokens: {
      USDC: { address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 },
      USDT: { address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6 },
    },
    explorer: "https://etherscan.io/tx/",
  },
};

export const IP_GUIDES = [
  {
    slug: "ipinfo-free-alternative-no-api-key",
    title: "IPinfo & IPQualityScore Alternative Without $99/mo Subscriptions or API Keys",
    summary:
      "How AI agents and SaaS apps resolve IP geolocation, ASN, cloud provider CIDRs, Tor exits, and Spamhaus DROP risk via $0.003 x402 calls.",
    faq: [
      {
        q: "Does IpPulse require an IPinfo or MaxMind API key?",
        a: "No. IpPulse embeds official Tor Project, Spamhaus DROP/EDROP, AWS, GCP, Cloudflare, and GitHub CIDR tables locally and fuses live ipwho.is + RIPEstat + RIR RDAP lookups.",
      },
      {
        q: "Are private, loopback, or malformed IPs charged?",
        a: "No. Malformed or non-routable private/bogon IPs fail fast with HTTP 400 validation before x402 settlement.",
      },
    ],
  },
  {
    slug: "detect-aws-gcp-cloudflare-ips-nodejs",
    title: "Detect AWS, GCP, Cloudflare & Datacenter IPs in Under 1ms in Node.js",
    summary:
      "Replace brittle regex and stale ASN lists with sorted integer interval binary search over official cloud provider IP ranges.",
    faq: [
      {
        q: "How fast is the embedded CIDR lookup?",
        a: "IpPulse converts IPv4 addresses into 32-bit unsigned integers and runs binary search across merged cloud and Spamhaus intervals in under 1ms.",
      },
      {
        q: "Why combine PTR reverse DNS with ASN checks?",
        a: "Reverse DNS hostnames reveal residential DSL/fiber pools versus datacenter hosts like ec2, hetzner, vultr, or ovh even on newly allocated blocks.",
      },
    ],
  },
  {
    slug: "tor-exit-spamhaus-drop-fraud-middleware",
    title: "Block Tor Exit Nodes & Spamhaus DROP Hijacked CIDRs Before Checkout",
    summary:
      "Stop credential stuffing, trial abuse, and carding bots at signup and checkout using deterministic threat feeds and risk scoring.",
    faq: [
      {
        q: "What triggers a BLOCK verdict in IpPulse?",
        a: "Exact match on Spamhaus DROP/EDROP hijacked ranges (risk 95+) or combined Tor Exit + high-risk signals (score >= 75).",
      },
      {
        q: "Can I batch-screen up to 25 IPs in one call?",
        a: "Yes. POST /api/ip/batch screens up to 25 deduplicated IPs in parallel for $0.03 Base USDC.",
      },
    ],
  },
  {
    slug: "x402-ip-risk-mcp-server-guide",
    title: "Connect Claude, Cursor & Autonomous Agents to Live IP Fraud Intel via MCP",
    summary:
      "Use IpPulse Streamable HTTP /mcp or npx --stdio to screen IPs, ASNs, and proxy risk inside agent toolchains.",
    faq: [
      {
        q: "Which MCP tools are exposed by IpPulse?",
        a: "IpPulse exposes inspect_ip_intel, screen_ip_risk, batch_screen_ips and their paid x402 counterparts with full readOnlyHint annotations.",
      },
      {
        q: "Can I run IpPulse offline via npx?",
        a: "Yes. Run npx -y github:gewenbo01-debug/ippulse-x402 --sample or --stdio with zero external dependencies.",
      },
    ],
  },
  {
    slug: "ofac-geo-compliance-ip-screening",
    title: "Sanctioned Jurisdiction & Proxy Risk Screening for Fintech and Web3 Apps",
    summary:
      "Combine IP country geolocation, Tor/VPN detection, and RDAP abuse contacts into auditable SHA-256 compliance receipts.",
    faq: [
      {
        q: "What does the auditReceipt hash cover?",
        a: "Every IpPulse response includes a deterministic SHA-256 digest over the normalized IP, risk score, verdict, ASN, and threat flags.",
      },
      {
        q: "How can teams self-host the middleware?",
        a: "Unlock the $19 IpPulse Fraud Shield Kit (5-chain USDC/USDT or PayPal) for Express/Next.js/Cloudflare Worker middleware and index updater scripts.",
      },
    ],
  },
];
