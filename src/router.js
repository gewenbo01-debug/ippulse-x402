/**
 * Shared HTTP router for Vercel Serverless (api/index.js) and local Node server (server.js).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CANONICAL_URL,
  DEFAULT_SAMPLE_BATCH_IPS,
  DEFAULT_SAMPLE_CLOUD_IP,
  DEFAULT_SAMPLE_IP,
  IP_GUIDES,
  PAY_TO_ADDRESS,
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
  loadIpIndex,
  screenIpRisk,
  validateBatchIps,
  validatePublicIp,
} from "./ipEngine.js";
import { buildLlmsTxt, buildOpenApiSpec, buildX402Catalog } from "./discovery.js";
import { MCP_TOOLS, handleMcpRequest } from "./mcp.js";
import { renderBadgeSvg, renderGuidePage, renderHomePage, renderReportPage } from "./pages.js";
import {
  buildSampleZipBuffer,
  buildZipBuffer,
  getKitManifest,
  verifyKitToken,
  verifyOnChainStablecoinOrder,
} from "./txVerifier.js";
import {
  buildCompactPaymentHeader,
  buildPaymentRequiredBody,
  encodeBase64Json,
  extractPaymentHeader,
  verifyAndSettleX402,
} from "./x402.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");

function corsHeaders(extra = {}) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, Authorization",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
    ...extra,
  };
}

function sendRaw(req, res, statusCode, body, headers = {}) {
  res.writeHead(statusCode, corsHeaders(headers));
  if (req.method === "HEAD") {
    res.end();
    return;
  }
  res.end(body);
}

function sendJson(req, res, statusCode, data, extraHeaders = {}) {
  sendRaw(req, res, statusCode, JSON.stringify(data, null, 2), {
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
}

function sendHtml(req, res, statusCode, html) {
  sendRaw(req, res, statusCode, html, {
    "Content-Type": "text/html; charset=utf-8",
  });
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

function getBaseUrl(req) {
  const host = req.headers["x-forwarded-host"] || req.headers.host || "";
  if (host.includes("ippulse.psyverse.fun")) return CANONICAL_URL;
  if (!host) return CANONICAL_URL;
  const proto =
    req.headers["x-forwarded-proto"] ||
    (host.startsWith("127.0.0.1") || host.startsWith("localhost") ? "http" : "https");
  return `${proto}://${host}`;
}

async function handlePaidX402Route({
  req,
  res,
  baseUrl,
  amountAtomic,
  description,
  bazaarMeta,
  validateInput,
  runner,
}) {
  const resourceUrl = `${baseUrl}${new URL(req.url, baseUrl).pathname}`;
  const paymentPayload = extractPaymentHeader(req.headers);

  if (!paymentPayload) {
    const body = buildPaymentRequiredBody({ amountAtomic, resourceUrl, description, bazaarMeta });
    const encoded = encodeBase64Json(body);
    return sendJson(req, res, 402, body, {
      "PAYMENT-REQUIRED":
        encoded.length <= 8192 ? encoded : buildCompactPaymentHeader({ amountAtomic, resourceUrl, description }),
    });
  }

  const inputError = validateInput ? validateInput() : null;
  if (inputError) {
    return sendJson(req, res, 400, { error: inputError });
  }

  let settled;
  try {
    settled = await verifyAndSettleX402({
      paymentPayload,
      amountAtomic,
      resourceUrl,
      description,
    });
  } catch (err) {
    return sendJson(req, res, 400, { error: err?.message || "Invalid request parameters" });
  }

  if (!settled.ok) {
    const body = {
      ...buildPaymentRequiredBody({ amountAtomic, resourceUrl, description, bazaarMeta }),
      verificationFailedReason: settled.reason,
    };
    const encoded = encodeBase64Json(body);
    return sendJson(req, res, 402, body, {
      "PAYMENT-REQUIRED":
        encoded.length <= 8192 ? encoded : buildCompactPaymentHeader({ amountAtomic, resourceUrl, description }),
    });
  }

  const result = await runner();
  const receiptHeader = encodeBase64Json({
    success: true,
    payer: settled.payer,
    settlement: settled.settlement,
  });
  return sendJson(
    req,
    res,
    200,
    { ...result, x402_settlement: settled.settlement },
    { "PAYMENT-RESPONSE": receiptHeader, "X-PAYMENT-RESPONSE": receiptHeader }
  );
}

export async function routeRequest(req, res) {
  if (req.method === "OPTIONS") {
    res.writeHead(204, corsHeaders());
    res.end();
    return;
  }

  const baseUrl = getBaseUrl(req);
  const urlObj = new URL(req.url || "/", baseUrl);
  const pathname = urlObj.pathname;

  if (pathname === "/" && (req.method === "GET" || req.method === "HEAD")) {
    return sendHtml(req, res, 200, renderHomePage(baseUrl));
  }

  if (pathname === "/icon.svg" && (req.method === "GET" || req.method === "HEAD")) {
    const svgPath = path.join(PUBLIC_DIR, "icon.svg");
    if (fs.existsSync(svgPath)) {
      return sendRaw(req, res, 200, fs.readFileSync(svgPath), { "Content-Type": "image/svg+xml" });
    }
  }

  if (pathname === "/og.png" && (req.method === "GET" || req.method === "HEAD")) {
    const pngPath = path.join(PUBLIC_DIR, "og.png");
    if (fs.existsSync(pngPath)) {
      return sendRaw(req, res, 200, fs.readFileSync(pngPath), { "Content-Type": "image/png" });
    }
  }

  if (pathname === "/badge.svg" && (req.method === "GET" || req.method === "HEAD")) {
    const ip = urlObj.searchParams.get("ip");
    if (ip && !validatePublicIp(ip)) {
      try {
        const resIntel = await inspectIpIntel(ip);
        return sendRaw(
          req,
          res,
          200,
          renderBadgeSvg({
            label: `IpPulse ${resIntel.ip}`,
            metric: `${resIntel.risk.verdict} · RISK ${resIntel.risk.riskScore}/100`,
          }),
          { "Content-Type": "image/svg+xml" }
        );
      } catch {
        // fallback below
      }
    }
    return sendRaw(req, res, 200, renderBadgeSvg({}), { "Content-Type": "image/svg+xml" });
  }

  if (pathname === "/report" && (req.method === "GET" || req.method === "HEAD")) {
    const ip = urlObj.searchParams.get("ip");
    if (ip && !validatePublicIp(ip)) {
      try {
        const live = await screenIpRisk(ip);
        return sendHtml(req, res, 200, renderReportPage(live, baseUrl));
      } catch {
        // fallback sample
      }
    }
    return sendHtml(req, res, 200, renderReportPage(getSampleRisk(), baseUrl));
  }

  if (pathname.startsWith("/guides/") && (req.method === "GET" || req.method === "HEAD")) {
    const slug = pathname.replace("/guides/", "");
    const guide = IP_GUIDES.find((g) => g.slug === slug);
    if (!guide) return sendJson(req, res, 404, { error: "Guide not found" });
    return sendHtml(req, res, 200, renderGuidePage(guide, baseUrl));
  }

  if (pathname === "/robots.txt" && (req.method === "GET" || req.method === "HEAD")) {
    return sendRaw(req, res, 200, `User-agent: *\nAllow: /\nSitemap: ${baseUrl}/sitemap.xml\n`, {
      "Content-Type": "text/plain; charset=utf-8",
    });
  }

  if (pathname === "/sitemap.xml" && (req.method === "GET" || req.method === "HEAD")) {
    const urls = [
      `${baseUrl}/`,
      `${baseUrl}/report`,
      ...IP_GUIDES.map((g) => `${baseUrl}/guides/${g.slug}`),
    ];
    const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls
      .map((u) => `  <url><loc>${u}</loc></url>`)
      .join("\n")}\n</urlset>`;
    return sendRaw(req, res, 200, xml, { "Content-Type": "application/xml; charset=utf-8" });
  }

  if (pathname === "/llms.txt" && (req.method === "GET" || req.method === "HEAD")) {
    return sendRaw(req, res, 200, buildLlmsTxt(baseUrl), { "Content-Type": "text/plain; charset=utf-8" });
  }

  if (pathname === "/openapi.json" && (req.method === "GET" || req.method === "HEAD")) {
    return sendJson(req, res, 200, buildOpenApiSpec(baseUrl));
  }

  if (pathname === "/.well-known/x402.json" && (req.method === "GET" || req.method === "HEAD")) {
    return sendJson(req, res, 200, buildX402Catalog(baseUrl));
  }

  if (pathname === "/.well-known/mcp.json" && (req.method === "GET" || req.method === "HEAD")) {
    return sendJson(req, res, 200, {
      mcpServers: {
        [SERVICE_ID]: {
          url: `${baseUrl}/mcp`,
          transport: "streamable-http",
          tools: MCP_TOOLS.map((t) => t.name),
        },
      },
    });
  }

  if (pathname === "/api/health" && (req.method === "GET" || req.method === "HEAD")) {
    const idx = loadIpIndex();
    return sendJson(req, res, 200, {
      ok: true,
      service: SERVICE_ID,
      version: SERVICE_VERSION,
      payTo: PAY_TO_ADDRESS,
      network: "eip155:8453",
      indexCounts: idx.counts,
      indexGeneratedAt: idx.generatedAt,
      paidEndpoints: ["/api/ip/intel", "/api/ip/risk", "/api/ip/batch"],
    });
  }

  if (pathname === "/api/sample/intel" && (req.method === "GET" || req.method === "HEAD")) {
    return sendJson(req, res, 200, getSampleIntel());
  }

  if (pathname === "/api/sample/risk" && (req.method === "GET" || req.method === "HEAD")) {
    return sendJson(req, res, 200, getSampleRisk());
  }

  if (pathname === "/api/sample/batch" && (req.method === "GET" || req.method === "HEAD")) {
    return sendJson(req, res, 200, getSampleBatch());
  }

  if (pathname === "/api/preview" && (req.method === "GET" || req.method === "HEAD")) {
    const mode = urlObj.searchParams.get("mode") || "intel";
    const ip = urlObj.searchParams.get("ip") || DEFAULT_SAMPLE_IP;
    const err = validatePublicIp(ip);
    if (err) return sendJson(req, res, 400, { error: err });
    try {
      const data = mode === "risk" ? await screenIpRisk(ip) : await inspectIpIntel(ip);
      return sendJson(req, res, 200, { preview: true, ...data });
    } catch (e) {
      return sendJson(req, res, 502, { error: e?.message || "Upstream lookup failed" });
    }
  }

  if (pathname === "/api/kit-manifest" && (req.method === "GET" || req.method === "HEAD")) {
    return sendJson(req, res, 200, getKitManifest());
  }

  if (pathname === "/api/sample-kit" && (req.method === "GET" || req.method === "HEAD")) {
    const zip = buildSampleZipBuffer();
    return sendRaw(req, res, 200, zip, {
      "Content-Type": "application/zip",
      "Content-Disposition": 'attachment; filename="ippulse-sample-kit.zip"',
    });
  }

  if (pathname === "/api/verify-tx" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      const result = await verifyOnChainStablecoinOrder(body);
      return sendJson(req, res, result.status, result);
    } catch {
      return sendJson(req, res, 400, { verified: false, error: "Invalid JSON body" });
    }
  }

  if (pathname === "/api/download-kit" && (req.method === "GET" || req.method === "HEAD")) {
    const token = urlObj.searchParams.get("token") || "";
    const check = verifyKitToken(token);
    if (!check.valid) return sendJson(req, res, 403, { error: check.reason });
    const zip = buildZipBuffer();
    return sendRaw(req, res, 200, zip, {
      "Content-Type": "application/zip",
      "Content-Disposition": 'attachment; filename="ippulse-fraud-shield-kit-v1.0.zip"',
    });
  }

  if (pathname === "/api/ip/intel" && (req.method === "GET" || req.method === "POST")) {
    let body = {};
    if (req.method === "POST") {
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(req, res, 400, { error: "Invalid JSON body" });
      }
    }
    const ip = urlObj.searchParams.get("ip") || body.ip;
    return handlePaidX402Route({
      req,
      res,
      baseUrl,
      amountAtomic: PRICING.intelAtomic,
      description: "IP Geolocation, ASN, Cloud CIDR & Tor/Spamhaus Intel ($0.003 Base USDC)",
      bazaarMeta: {
        method: req.method,
        queryParams: { ip: DEFAULT_SAMPLE_IP },
        outputExample: getSampleIntel(),
      },
      validateInput: () => validatePublicIp(ip),
      runner: () => inspectIpIntel(ip),
    });
  }

  if (pathname === "/api/ip/risk" && (req.method === "GET" || req.method === "POST")) {
    let body = {};
    if (req.method === "POST") {
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(req, res, 400, { error: "Invalid JSON body" });
      }
    }
    const ip = urlObj.searchParams.get("ip") || body.ip;
    return handlePaidX402Route({
      req,
      res,
      baseUrl,
      amountAtomic: PRICING.riskAtomic,
      description: "Deep IP Fraud, Reverse PTR & Proxy Risk Screen ($0.005 Base USDC)",
      bazaarMeta: {
        method: req.method,
        queryParams: { ip: DEFAULT_SAMPLE_CLOUD_IP },
        outputExample: getSampleRisk(),
      },
      validateInput: () => validatePublicIp(ip),
      runner: () => screenIpRisk(ip),
    });
  }

  if (pathname === "/api/ip/batch" && (req.method === "GET" || req.method === "POST")) {
    let body = {};
    if (req.method === "POST") {
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(req, res, 400, { error: "Invalid JSON body" });
      }
    }
    const ipsParam = urlObj.searchParams.get("ips");
    const ips = Array.isArray(body.ips)
      ? body.ips
      : ipsParam
        ? ipsParam.split(",").map((s) => s.trim()).filter(Boolean)
        : null;
    return handlePaidX402Route({
      req,
      res,
      baseUrl,
      amountAtomic: PRICING.batchAtomic,
      description: "Batch IP Fraud & Sybil Risk Screening up to 25 IPs ($0.03 Base USDC)",
      bazaarMeta: {
        method: "POST",
        bodyParams: { ips: DEFAULT_SAMPLE_BATCH_IPS },
        outputExample: getSampleBatch(),
      },
      validateInput: () => validateBatchIps(ips),
      runner: () => batchScreenIps(ips),
    });
  }

  if (pathname === "/mcp") {
    if (req.method === "GET" || req.method === "HEAD") {
      return sendJson(req, res, 200, {
        name: SERVICE_NAME,
        service: SERVICE_ID,
        version: SERVICE_VERSION,
        transport: "streamable-http",
        tools: MCP_TOOLS.map((t) => t.name),
      });
    }
    if (req.method === "POST") {
      try {
        const body = await readJsonBody(req);
        const rpcResp = await handleMcpRequest(body, { headers: req.headers, baseUrl });
        return sendJson(req, res, 200, rpcResp);
      } catch (err) {
        return sendJson(req, res, 400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: err?.message || "Invalid JSON-RPC payload" },
        });
      }
    }
  }

  return sendJson(req, res, 404, { error: "Not found", path: pathname });
}
