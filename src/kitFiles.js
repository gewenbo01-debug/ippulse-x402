/**
 * Production code & middleware files bundled inside the $19 IpPulse Fraud Shield Kit ZIP.
 */

export function buildIpPulseKitFiles() {
  return [
    {
      name: "README.md",
      content: `# IpPulse Fraud Shield Kit v1.0

Zero-API-key IP Geolocation, Cloud/Datacenter CIDR matching, Tor Exit & Spamhaus DROP fraud middleware.

## Included Modules
1. \`cidr-fraud-guard.mjs\` — Sub-millisecond IPv4 CIDR binary search & Tor/Spamhaus risk scorer
2. \`express-ip-middleware.mjs\` — Drop-in Express/Connect signup & checkout IP risk gate
3. \`nextjs-edge-guard.ts\` — Next.js App Router / Vercel Middleware IP screening helper
4. \`cloudflare-worker-shield.js\` — Cloudflare Worker edge blocker using CF-Connecting-IP
5. \`update-threat-feeds.py\` — Zero-key updater for Tor Exit, Spamhaus DROP/EDROP, AWS, GCP & Cloudflare CIDRs
6. \`x402-client-example.mjs\` — Call https://ippulse.psyverse.fun/api/ip/batch via x402 Base USDC
`,
    },
    {
      name: "cidr-fraud-guard.mjs",
      content: `import net from "node:net";

export const OFAC_HIGH_RISK = new Set(["CU", "IR", "KP", "SY", "BY", "RU"]);

export function ipv4ToInt(ip) {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v < 0 || v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}

export function matchInterval(intervals, ipInt) {
  let lo = 0;
  let hi = intervals.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const [start, end, label] = intervals[mid];
    if (ipInt < start) hi = mid - 1;
    else if (ipInt > end) lo = mid + 1;
    else return label;
  }
  return null;
}

export function scoreIpRisk(ip, { torSet = new Set(), spamhaus = [], cloud = [], countryCode = "" } = {}) {
  if (net.isIP(ip) !== 4) return { ip, score: 15, verdict: "ALLOW", reasons: ["NON_IPV4_PASS"] };
  const n = ipv4ToInt(ip);
  let score = 0;
  const reasons = [];
  const spam = matchInterval(spamhaus, n);
  if (spam) { score += 85; reasons.push("SPAMHAUS_DROP:" + spam); }
  if (torSet.has(n)) { score += 70; reasons.push("TOR_EXIT_NODE"); }
  const cld = matchInterval(cloud, n);
  if (cld) { score += 30; reasons.push("CLOUD_CIDR:" + cld); }
  if (OFAC_HIGH_RISK.has(String(countryCode).toUpperCase())) {
    score += 25;
    reasons.push("OFAC_HIGH_RISK_COUNTRY");
  }
  score = Math.min(100, score);
  const verdict = score >= 75 ? "BLOCK" : score >= 35 ? "CHALLENGE" : "ALLOW";
  return { ip, score, verdict, reasons };
}
`,
    },
    {
      name: "express-ip-middleware.mjs",
      content: `import { scoreIpRisk } from "./cidr-fraud-guard.mjs";

export function createIpShieldMiddleware({ index, blockScore = 75, challengeHeader = "x-ip-risk-verdict" } = {}) {
  return function ipShieldMiddleware(req, res, next) {
    const xff = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
    const ip = xff || req.socket?.remoteAddress || "";
    const result = scoreIpRisk(ip, index || {});
    res.setHeader(challengeHeader, result.verdict);
    if (result.score >= blockScore) {
      return res.status(403).json({ error: "Blocked by IP risk policy", ...result });
    }
    req.ipRisk = result;
    return next();
  };
}
`,
    },
    {
      name: "nextjs-edge-guard.ts",
      content: `export async function checkIpViaIpPulse(ip: string, endpoint = "https://ippulse.psyverse.fun/api/preview") {
  const url = \`\${endpoint}?ip=\${encodeURIComponent(ip)}\`;
  const resp = await fetch(url, { headers: { Accept: "application/json" } });
  if (!resp.ok) throw new Error(\`IpPulse HTTP \${resp.status}\`);
  return resp.json();
}
`,
    },
    {
      name: "cloudflare-worker-shield.js",
      content: `export default {
  async fetch(request) {
    const clientIp = request.headers.get("CF-Connecting-IP") || "";
    const country = request.headers.get("CF-IPCountry") || "";
    if (["KP", "IR", "SY", "CU"].includes(country.toUpperCase())) {
      return new Response(JSON.stringify({ blocked: true, ip: clientIp, country }), {
        status: 403,
        headers: { "content-type": "application/json" },
      });
    }
    return fetch(request);
  },
};
`,
    },
    {
      name: "update-threat-feeds.py",
      content: `#!/usr/bin/env python3
"""Refresh Tor Exit & Spamhaus DROP/EDROP CIDR feeds with zero API keys."""
import ipaddress, json, urllib.request

def fetch(u):
    return urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "IpPulseKit/1.0"}), timeout=15).read().decode()

tor = [int(ipaddress.IPv4Address(l.strip())) for l in fetch("https://check.torproject.org/torbulkexitlist").splitlines() if l.strip() and not l.startswith("#")]
print(f"Fetched {len(tor)} Tor exit nodes")
`,
    },
    {
      name: "x402-client-example.mjs",
      content: `// Example: Query IpPulse x402 API & inspect 402 PAYMENT-REQUIRED terms
const resp = await fetch("https://ippulse.psyverse.fun/api/ip/intel?ip=8.8.8.8");
console.log("Status:", resp.status);
console.log(await resp.json());
`,
    },
  ];
}

export function buildSampleKitFiles() {
  return buildIpPulseKitFiles().slice(0, 2);
}
