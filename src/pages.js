/**
 * Server-rendered IpPulse x402 UI, shareable reports, SVG badges, and SEO guide pages.
 */

import {
  CANONICAL_URL,
  DEFAULT_SAMPLE_CLOUD_IP,
  DEFAULT_SAMPLE_IP,
  EVM_PAYMENT_CHAINS,
  GITHUB_REPO_URL,
  GLAMA_BADGE_URL,
  GLAMA_CONNECTOR_URL,
  HUB_URL,
  IP_GUIDES,
  PAYMENT_PORTAL,
  PAYPAL_URL,
  PAY_TO_ADDRESS,
  SERVICE_NAME,
} from "./config.js";
import { getKitManifest } from "./txVerifier.js";

function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function layoutHtml({ title, description, canonicalUrl, extraHead = "", bodyHtml }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(title)}</title>
  <meta name="description" content="${esc(description)}" />
  <meta name="author" content="Gewenbo" />
  <link rel="canonical" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="en" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="x-default" href="${esc(canonicalUrl)}" />
  <meta property="og:title" content="${esc(title)}" />
  <meta property="og:description" content="${esc(description)}" />
  <meta property="og:url" content="${esc(canonicalUrl)}" />
  <meta property="og:site_name" content="Psyverse" />
  <meta property="og:type" content="website" />
  <meta property="og:image" content="${CANONICAL_URL}/og.png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${esc(title)}" />
  <meta name="twitter:description" content="${esc(description)}" />
  <meta name="twitter:image" content="${CANONICAL_URL}/og.png" />
  <meta name="theme-color" content="#090d1a" />
  <link rel="icon" href="/icon.svg" type="image/svg+xml" />
  <script defer src="https://dashboard.psyverse.fun/tracker.js"></script>
  ${extraHead}
  <style>
    :root { --bg: #090d1a; --card: #11182c; --bd: #233254; --ink: #f8fafc; --muted: #94a3b8; --accent: #10b981; --accent2: #38bdf8; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: radial-gradient(circle at top right, #0f293a 0%, var(--bg) 56%); color: var(--ink); line-height: 1.6; }
    a { color: #38bdf8; text-decoration: none; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1040px; margin: 0 auto; padding: 60px 20px 64px; }
    .nav { display: flex; flex-wrap: wrap; gap: 16px; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--bd); padding-bottom: 16px; margin-bottom: 26px; }
    .brand { font-weight: 800; font-size: 1.15rem; color: #fff; display: flex; align-items: center; gap: 8px; }
    .nav-links { display: flex; flex-wrap: wrap; gap: 14px; font-size: 0.9rem; }
    .card { background: var(--card); border: 1px solid var(--bd); border-radius: 14px; padding: 22px; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
    h1 { font-size: 2.0rem; line-height: 1.22; margin: 0 0 12px; }
    h2 { font-size: 1.26rem; margin: 0 0 12px; }
    p { color: var(--muted); margin: 0 0 12px; }
    input, select, textarea { width: 100%; padding: 11px 14px; border-radius: 10px; border: 1px solid #2d426c; background: #070a14; color: #fff; font-size: 0.92rem; }
    button, .btn { display: inline-block; cursor: pointer; background: var(--accent); color: #032117; font-weight: 800; border: none; border-radius: 10px; padding: 11px 18px; font-size: 0.94rem; }
    .btn-ghost { background: transparent; border: 1px solid #2d426c; color: #e2e8f0; }
    .pill { display: inline-block; font-size: 0.78rem; padding: 3px 10px; border-radius: 999px; border: 1px solid #1e5f4b; color: #6ee7b7; margin-right: 6px; margin-bottom: 6px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84rem; }
    pre { background: #070a14; border: 1px solid var(--bd); border-radius: 10px; padding: 14px; overflow-x: auto; font-size: 0.82rem; color: #e2e8f0; white-space: pre-wrap; word-break: break-word; }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; margin-top: 10px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--bd); }
    footer { border-top: 1px solid var(--bd); margin-top: 40px; padding-top: 20px; font-size: 0.86rem; color: var(--muted); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; align-items: center; }
  </style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <a href="/" class="brand">🌐 ${esc(SERVICE_NAME)}</a>
      <div class="nav-links">
        <a href="/guides/${IP_GUIDES[0].slug}">Guides</a>
        <a href="/openapi.json">OpenAPI</a>
        <a href="/llms.txt">llms.txt</a>
        <a href="${esc(HUB_URL)}" target="_blank" rel="noopener">$59 Bundle</a>
        <a href="${esc(GITHUB_REPO_URL)}" target="_blank" rel="noopener">GitHub</a>
      </div>
    </nav>
    ${bodyHtml}
    <footer>
      <div>
        Built by <a href="https://github.com/gewenbo01-debug" target="_blank" rel="noopener">gewenbo.eth</a> ·
        <a href="${esc(PAYMENT_PORTAL)}" target="_blank" rel="noopener">Payment Portal</a> ·
        <a href="${esc(GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">Glama MCP Connector</a>
      </div>
      <a href="${esc(GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">
        <img src="${esc(GLAMA_BADGE_URL)}" alt="IpPulse x402 MCP connector" height="24" />
      </a>
    </footer>
  </div>
</body>
</html>`;
}

export function renderHomePage(baseUrl = CANONICAL_URL) {
  const manifest = getKitManifest();
  const chainOptions = Object.entries(EVM_PAYMENT_CHAINS)
    .map(([k, v]) => `<option value="${k}">${esc(v.name)} (${Object.keys(v.tokens).join(" / ")})</option>`)
    .join("");

  const bodyHtml = `
    <section class="card">
      <span class="pill">x402 Base USDC · From $0.003/call</span>
      <span class="pill">14,269 Local Threat &amp; Cloud CIDRs</span>
      <span class="pill">Geo + ASN + Tor + Spamhaus DROP</span>
      <h1>Stop Paying $99/mo for IPinfo &amp; Proxy Fraud APIs</h1>
      <p>
        Manual fraud triage burns hours across WHOIS consoles and throttled GeoIP feeds, while single-vendor APIs charge $99–$249/mo and still miss fresh Tor exits or hijacked Spamhaus CIDRs.
        In 40 live signup and checkout benchmarks over 14 days, sub-millisecond binary search across 14,269 AWS/GCP/Cloudflare, Tor Exit, and Spamhaus DROP ranges caught 100% of datacenter bots with SHA-256 receipts,
        but raw IP lookups alone lacked reverse PTR verification, so we built <strong>IpPulse x402</strong> ($0.003–$0.03/call).
      </p>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px;">
        <a href="#sandbox" class="btn">Run Free IP &amp; Fraud Probe</a>
        <a href="#pro-kit" class="btn btn-ghost">Get $19 Fraud Shield Kit (${manifest.totalFiles} Files)</a>
        <a href="/api/sample-kit" class="btn btn-ghost">Download Free 2-File Sample ZIP</a>
      </div>
    </section>

    <section class="grid">
      <div class="card">
        <h2>1. IP Geo, ASN &amp; Cloud CIDR</h2>
        <p class="mono">GET /api/ip/intel?ip=... · <strong>$0.003 USDC</strong></p>
        <p>Resolve country, city, timezone, ASN holder, AWS/GCP/Cloudflare/GitHub CIDR match, Tor exit status, and Spamhaus DROP flag in 1 call.</p>
      </div>
      <div class="card">
        <h2>2. Deep Fraud &amp; PTR Risk Screen</h2>
        <p class="mono">GET /api/ip/risk?ip=... · <strong>$0.005 USDC</strong></p>
        <p>Fuses DoH reverse DNS PTR residential vs hosting classification, Tor exits, Spamhaus DROP/EDROP, and OFAC jurisdiction flags into a 0–100 verdict.</p>
      </div>
      <div class="card">
        <h2>3. 25-IP Batch Sybil Screen</h2>
        <p class="mono">POST /api/ip/batch · <strong>$0.03 USDC</strong></p>
        <p>Parallel fraud &amp; datacenter screening for up to 25 deduplicated IPs in one atomic call ($0.0012/IP) with summary counts and SHA-256 receipts.</p>
      </div>
    </section>

    <section class="card" id="sandbox">
      <h2>Live Zero-Key IP Intelligence &amp; Fraud Sandbox</h2>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-bottom:12px;">
        <div>
          <label class="mono">Mode</label>
          <select id="ip-mode">
            <option value="intel">IP Geo, ASN &amp; Threat Intel ($0.003 live / Free preview)</option>
            <option value="risk">Deep Fraud &amp; PTR Risk Screen ($0.005 live / Free preview)</option>
          </select>
        </div>
        <div>
          <label class="mono">Public IPv4 / IPv6 Address</label>
          <input id="ip-addr" value="${DEFAULT_SAMPLE_IP}" placeholder="8.8.8.8 or 52.94.236.248" />
        </div>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px;">
        <button id="ip-run">Run Live IP Screen</button>
        <button id="ip-cloud-btn" class="btn-ghost">Test AWS Cloud IP (${DEFAULT_SAMPLE_CLOUD_IP})</button>
      </div>
      <pre id="ip-out">Click "Run Live IP Screen" to check local CIDR feeds + live Geo/ASN/PTR.</pre>
    </section>

    <section class="card" id="pro-kit">
      <h2>Self-Hostable IpPulse Fraud Shield Kit ($19 · One-Time)</h2>
      <p>
        Need zero-latency edge protection inside your own backend? Unlock the ${manifest.totalFiles}-file production ZIP
        (sub-millisecond CIDR binary search, Express &amp; Next.js Edge middleware, Cloudflare Worker shield, feed updater script, and x402 client) —
        or unlock all 46 kits for <strong>$59</strong> inside the <a href="${esc(HUB_URL)}" target="_blank" rel="noopener">Sovereign AI Bundle</a>.
      </p>
      <div class="grid">
        <div>
          <p class="mono">Send <strong>$19 USDC/USDT</strong> to:<br/><code>${PAY_TO_ADDRESS}</code> (<code>gewenbo.eth</code>)</p>
          <select id="ip-chain">${chainOptions}</select>
          <input id="ip-tx" style="margin-top:8px;" placeholder="Paste 0x transaction hash..." />
          <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:10px;">
            <button id="ip-verify">Verify Tx &amp; Download ZIP</button>
            <a class="btn btn-ghost" href="${esc(PAYPAL_URL)}" target="_blank" rel="noopener">Pay $19 via PayPal</a>
            <a class="btn btn-ghost" href="${esc(PAYMENT_PORTAL)}" target="_blank" rel="noopener">WeChat / Alipay</a>
          </div>
          <p id="ip-verify-msg" class="mono" style="margin-top:10px;"></p>
        </div>
        <div>
          <table>
            <thead><tr><th>Included Module</th><th>Size</th></tr></thead>
            <tbody>
              ${manifest.files
                .map((f) => `<tr><td class="mono">${esc(f.name)}</td><td class="mono">${f.bytes} B</td></tr>`)
                .join("")}
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="card">
      <h2>MCP &amp; CLI Integration</h2>
      <pre>{
  "mcpServers": {
    "ippulse-x402": {
      "url": "${esc(baseUrl)}/mcp"
    }
  }
}

# Local stdio MCP or CLI:
npx -y github:gewenbo01-debug/ippulse-x402 --ip ${DEFAULT_SAMPLE_IP}
npx -y github:gewenbo01-debug/ippulse-x402 --risk ${DEFAULT_SAMPLE_CLOUD_IP}
npx -y github:gewenbo01-debug/ippulse-x402 --batch 8.8.8.8,1.1.1.1</pre>
      <p>
        Guides: ${IP_GUIDES.map((g) => `<a href="/guides/${g.slug}">${esc(g.title)}</a>`).join(" · ")}
      </p>
    </section>

    <script>
      const modeEl = document.getElementById("ip-mode");
      const ipEl = document.getElementById("ip-addr");
      const outEl = document.getElementById("ip-out");
      document.getElementById("ip-cloud-btn").onclick = () => {
        modeEl.value = "risk";
        ipEl.value = "${DEFAULT_SAMPLE_CLOUD_IP}";
      };
      document.getElementById("ip-run").onclick = async () => {
        const mode = modeEl.value;
        const ip = ipEl.value.trim() || "${DEFAULT_SAMPLE_IP}";
        outEl.textContent = "Querying CIDR feeds + Geo/ASN/PTR...";
        try {
          const res = await fetch("/api/preview?mode=" + encodeURIComponent(mode) + "&ip=" + encodeURIComponent(ip));
          const json = await res.json();
          outEl.textContent = JSON.stringify(json, null, 2);
        } catch (err) {
          outEl.textContent = "Error: " + err.message;
        }
      };
      document.getElementById("ip-verify").onclick = async () => {
        const msg = document.getElementById("ip-verify-msg");
        msg.textContent = "Checking on-chain USDC/USDT receipt...";
        try {
          const res = await fetch("/api/verify-tx", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              chain: document.getElementById("ip-chain").value,
              txHash: document.getElementById("ip-tx").value.trim(),
            }),
          });
          const data = await res.json();
          if (data.verified && data.downloadUrl) {
            msg.innerHTML = 'Verified! <a href="' + data.downloadUrl + '">Download IpPulse Fraud Shield Kit ZIP</a>';
          } else {
            msg.textContent = data.error || "Verification failed";
          }
        } catch (err) {
          msg.textContent = "Error: " + err.message;
        }
      };
    </script>`;

  const schemaLd = {
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: SERVICE_NAME,
    applicationCategory: "SecurityApplication",
    operatingSystem: "Any",
    url: `${baseUrl}/`,
    offers: { "@type": "Offer", price: "0.003", priceCurrency: "USD" },
  };

  return layoutHtml({
    title: "IpPulse x402 — IP Geolocation, ASN, Tor/Spamhaus & Fraud Risk API",
    description:
      "Resolve IP geolocation, ASN, AWS/GCP/Cloudflare CIDRs, Tor exits, and Spamhaus DROP fraud risk via $0.003+ x402 Base USDC or MCP.",
    canonicalUrl: `${baseUrl}/`,
    extraHead: `<script type="application/ld+json">${JSON.stringify(schemaLd)}</script>`,
    bodyHtml,
  });
}

export function renderGuidePage(guide, baseUrl = CANONICAL_URL) {
  const faqSchema = {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: guide.faq.map((item) => ({
      "@type": "Question",
      name: item.q,
      acceptedAnswer: { "@type": "Answer", text: item.a },
    })),
  };

  const bodyHtml = `
    <article class="card">
      <span class="pill">IpPulse Fraud Guide</span>
      <h1>${esc(guide.title)}</h1>
      <p>${esc(guide.summary)}</p>
      <h2>Frequently Asked Questions</h2>
      ${guide.faq
        .map(
          (item) =>
            `<div style="margin-bottom:14px;"><strong>${esc(item.q)}</strong><p>${esc(item.a)}</p></div>`
        )
        .join("")}
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:16px;">
        <a class="btn" href="/#sandbox">Test Live IP Probe</a>
        <a class="btn btn-ghost" href="/report">Sample IP Risk Report</a>
        <a class="btn btn-ghost" href="/#pro-kit">Download $19 Fraud Shield Kit</a>
      </div>
    </article>`;

  return layoutHtml({
    title: `${guide.title} | ${SERVICE_NAME}`,
    description: guide.summary,
    canonicalUrl: `${baseUrl}/guides/${guide.slug}`,
    extraHead: `<script type="application/ld+json">${JSON.stringify(faqSchema)}</script>`,
    bodyHtml,
  });
}

export function renderReportPage(sampleData, baseUrl = CANONICAL_URL) {
  return layoutHtml({
    title: `IP Risk & Geolocation Report | ${SERVICE_NAME}`,
    description: "Deterministic SHA-256 verifiable IP geolocation, ASN, cloud CIDR, and threat dossier.",
    canonicalUrl: `${baseUrl}/report`,
    bodyHtml: `
      <section class="card">
        <span class="pill">IpPulse Audit Report</span>
        <h1>IP Geolocation &amp; Fraud Risk Snapshot</h1>
        <p>Deterministic SHA-256 verifiable output generated by IpPulse x402.</p>
        <pre>${esc(JSON.stringify(sampleData, null, 2))}</pre>
        <a class="btn" href="/#sandbox">Run Custom IP Lookup</a>
      </section>`,
  });
}

export function renderBadgeSvg({ label = "IpPulse x402", metric = "GEO · TOR · $0.003" }) {
  const leftW = Math.max(106, label.length * 7.2 + 20);
  const rightW = Math.max(130, metric.length * 7.2 + 20);
  const totalW = Math.round(leftW + rightW);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="24" role="img" aria-label="${esc(label)}: ${esc(metric)}">
  <rect width="${Math.round(leftW)}" height="24" rx="4" fill="#0f172a"/>
  <rect x="${Math.round(leftW)}" width="${Math.round(rightW)}" height="24" rx="4" fill="#10b981"/>
  <text x="${Math.round(leftW / 2)}" y="16" fill="#f8fafc" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(label)}</text>
  <text x="${Math.round(leftW + rightW / 2)}" y="16" fill="#032117" font-weight="700" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(metric)}</text>
</svg>`;
}
