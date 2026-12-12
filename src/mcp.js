/**
 * Streamable HTTP & stdio MCP Server for IpPulse x402.
 */

import {
  DEFAULT_SAMPLE_BATCH_IPS,
  DEFAULT_SAMPLE_CLOUD_IP,
  DEFAULT_SAMPLE_IP,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  batchScreenIps,
  getSampleBatch,
  getSampleIntel,
  getSampleRisk,
  inspectIpIntel,
  screenIpRisk,
  validateBatchIps,
  validatePublicIp,
} from "./ipEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "inspect_ip_intel",
    description:
      "Inspect a public IPv4/IPv6 address for geolocation, ASN, cloud provider CIDR (AWS/GCP/Cloudflare/GitHub), Tor exit node, Spamhaus DROP listing, and fraud verdict (or pass sample=true).",
    annotations: {
      title: "IP Geolocation, ASN & Threat Feed Intel",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        ip: { type: "string", description: "Public IPv4 or IPv6 address (e.g. 8.8.8.8)" },
        sample: { type: "boolean", description: "Return calibrated offline sample without network calls" },
      },
    },
  },
  {
    name: "screen_ip_risk",
    description:
      "Run a deep IP fraud & proxy risk screen fusing reverse DNS PTR, Tor exit list, Spamhaus DROP/EDROP, cloud CIDRs, and OFAC jurisdiction flags (or pass sample=true).",
    annotations: {
      title: "Deep IP Fraud & PTR Risk Screen",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        ip: { type: "string", description: "Public IPv4 or IPv6 address (e.g. 52.94.236.248)" },
        sample: { type: "boolean", description: "Return calibrated offline sample without network calls" },
      },
    },
  },
  {
    name: "batch_screen_ips",
    description:
      "Batch-screen up to 25 public IP addresses in parallel for signup/checkout fraud and sybil filtering (or pass sample=true).",
    annotations: {
      title: "Batch IP Fraud & Sybil Risk Screen",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        ips: {
          type: "array",
          minItems: 1,
          maxItems: 25,
          items: { type: "string" },
          description: "Array of up to 25 public IP addresses",
        },
        sample: { type: "boolean", description: "Return calibrated offline sample without network calls" },
      },
    },
  },
  {
    name: "inspect_ip_intel_paid",
    description:
      "Paid x402 endpoint ($0.003 Base USDC): live IP geolocation, ASN, Cloud CIDR, Tor/Spamhaus & SHA-256 auditReceipt.",
    annotations: {
      title: "Paid IP Intel (x402)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["ip"],
      properties: {
        ip: { type: "string", description: "Public IPv4 or IPv6 address" },
      },
    },
  },
  {
    name: "screen_ip_risk_paid",
    description:
      "Paid x402 endpoint ($0.005 Base USDC): deep IP fraud, reverse PTR & proxy risk screen with SHA-256 auditReceipt.",
    annotations: {
      title: "Paid IP Fraud & PTR Screen (x402)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["ip"],
      properties: {
        ip: { type: "string", description: "Public IPv4 or IPv6 address" },
      },
    },
  },
  {
    name: "batch_screen_ips_paid",
    description:
      "Paid x402 endpoint ($0.03 Base USDC): parallel fraud & sybil screening for up to 25 public IPs.",
    annotations: {
      title: "Paid Batch IP Screening (x402)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["ips"],
      properties: {
        ips: {
          type: "array",
          minItems: 1,
          maxItems: 25,
          items: { type: "string" },
          description: "Array of up to 25 public IP addresses",
        },
      },
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function rpcOk(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function rpcErr(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

function toolJson(data, isError = false) {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
    ...(isError ? { isError: true } : {}),
  };
}

export async function handleMcpRequest(body, { headers = {}, baseUrl = "https://ippulse.psyverse.fun" } = {}) {
  const { id, method, params = {} } = body || {};

  if (method === "initialize") {
    return rpcOk(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "notifications/initialized" || method === "ping") {
    return rpcOk(id, {});
  }

  if (method === "tools/list") {
    return rpcOk(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    try {
      if (name === "inspect_ip_intel") {
        if (args.sample) return rpcOk(id, toolJson(getSampleIntel()));
        const ip = args.ip || DEFAULT_SAMPLE_IP;
        const err = validatePublicIp(ip);
        if (err) return rpcOk(id, toolJson({ error: err }, true));
        return rpcOk(id, toolJson(await inspectIpIntel(ip)));
      }

      if (name === "screen_ip_risk") {
        if (args.sample) return rpcOk(id, toolJson(getSampleRisk()));
        const ip = args.ip || DEFAULT_SAMPLE_CLOUD_IP;
        const err = validatePublicIp(ip);
        if (err) return rpcOk(id, toolJson({ error: err }, true));
        return rpcOk(id, toolJson(await screenIpRisk(ip)));
      }

      if (name === "batch_screen_ips") {
        if (args.sample) return rpcOk(id, toolJson(getSampleBatch()));
        const ips = args.ips || DEFAULT_SAMPLE_BATCH_IPS;
        const err = validateBatchIps(ips);
        if (err) return rpcOk(id, toolJson({ error: err }, true));
        return rpcOk(id, toolJson(await batchScreenIps(ips)));
      }

      const paidConfig = {
        inspect_ip_intel_paid: {
          amountAtomic: PRICING.intelAtomic,
          route: "/api/ip/intel",
          description: "IP Geolocation, ASN, Cloud CIDR & Tor/Spamhaus Intel ($0.003 Base USDC)",
          validate: () => validatePublicIp(args.ip),
          run: () => inspectIpIntel(args.ip),
        },
        screen_ip_risk_paid: {
          amountAtomic: PRICING.riskAtomic,
          route: "/api/ip/risk",
          description: "Deep IP Fraud, Reverse PTR & Proxy Risk Screen ($0.005 Base USDC)",
          validate: () => validatePublicIp(args.ip),
          run: () => screenIpRisk(args.ip),
        },
        batch_screen_ips_paid: {
          amountAtomic: PRICING.batchAtomic,
          route: "/api/ip/batch",
          description: "Batch IP Fraud & Sybil Risk Screening up to 25 IPs ($0.03 Base USDC)",
          validate: () => validateBatchIps(args.ips),
          run: () => batchScreenIps(args.ips),
        },
      }[name];

      if (paidConfig) {
        const inputErr = paidConfig.validate();
        if (inputErr) return rpcOk(id, toolJson({ error: inputErr }, true));
        const payHdr = extractPaymentHeader(headers);
        const resourceUrl = `${baseUrl}${paidConfig.route}`;
        if (!payHdr) {
          return rpcOk(
            id,
            toolJson(
              buildPaymentRequiredBody({
                amountAtomic: paidConfig.amountAtomic,
                resourceUrl,
                description: paidConfig.description,
              }),
              true
            )
          );
        }
        const settled = await verifyAndSettleX402({
          paymentPayload: payHdr,
          amountAtomic: paidConfig.amountAtomic,
          resourceUrl,
          description: paidConfig.description,
        });
        if (!settled.ok) {
          return rpcOk(id, toolJson({ error: settled.reason }, true));
        }
        const data = await paidConfig.run();
        return rpcOk(id, toolJson({ ...data, x402_settlement: settled.settlement }));
      }

      return rpcErr(id, -32601, `Unknown tool: ${name}`);
    } catch (err) {
      return rpcOk(id, toolJson({ error: err?.message || "Tool execution failed" }, true));
    }
  }

  return rpcErr(id, -32601, `Unknown method: ${method}`);
}
