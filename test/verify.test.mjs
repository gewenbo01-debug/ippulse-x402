import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import http from "node:http";
import test from "node:test";
import {
  computeIpRiskScore,
  getSampleBatch,
  getSampleIntel,
  getSampleRisk,
  ipv4ToInt,
  loadIpIndex,
  lookupLocalIntel,
  validateBatchIps,
  validatePublicIp,
} from "../src/ipEngine.js";
import { handleMcpRequest, MCP_TOOLS } from "../src/mcp.js";
import { renderHomePage } from "../src/pages.js";
import { routeRequest } from "../src/router.js";
import {
  buildSampleZipBuffer,
  buildZipBuffer,
  evaluateReceiptLogs,
  signKitToken,
  verifyKitToken,
} from "../src/txVerifier.js";
import { EVM_PAYMENT_CHAINS, PAY_TO_ADDRESS } from "../src/config.js";

test("IPv4 parsing and private/bogon rejection", () => {
  assert.equal(ipv4ToInt("8.8.8.8"), 134744072);
  assert.equal(validatePublicIp("8.8.8.8"), null);
  assert.ok(validatePublicIp("127.0.0.1")?.includes("loopback"));
  assert.ok(validatePublicIp("10.0.0.5")?.includes("RFC1918"));
  assert.ok(validatePublicIp("169.254.169.254")?.includes("link-local"));
  assert.ok(validatePublicIp("100.64.0.1")?.includes("CGNAT"));
  assert.ok(validatePublicIp("::1")?.includes("Non-routable"));
  assert.ok(validateBatchIps(["8.8.8.8", "192.168.1.1"])?.includes("RFC1918"));
  assert.ok(validateBatchIps(Array.from({ length: 26 }, () => "8.8.8.8"))?.includes("25"));
});

test("Local compressed index matches Cloud, Tor, and Spamhaus ranges", () => {
  const idx = loadIpIndex();
  assert.ok(idx.torSet.size > 500, "torExitNodes populated");
  assert.ok(idx.spamhaus.length > 500, "spamhausCidrs populated");
  assert.ok(idx.cloud.length > 1000, "cloudCidrs populated");

  const cf = lookupLocalIntel("104.16.132.229");
  assert.equal(cf.cloudMatch, "Cloudflare");

  const firstTorInt = [...idx.torSet][0];
  const torIp = [
    (firstTorInt >>> 24) & 0xff,
    (firstTorInt >>> 16) & 0xff,
    (firstTorInt >>> 8) & 0xff,
    firstTorInt & 0xff,
  ].join(".");
  assert.equal(lookupLocalIntel(torIp).torExit, true);

  const [spamStart] = idx.spamhaus[0];
  const spamIp = [
    (spamStart >>> 24) & 0xff,
    (spamStart >>> 16) & 0xff,
    (spamStart >>> 8) & 0xff,
    spamStart & 0xff,
  ].join(".");
  assert.ok(lookupLocalIntel(spamIp).spamhausMatch?.includes("Spamhaus"));
});

test("Risk scoring grades Spamhaus DROP and Tor Exit as BLOCK", () => {
  const blocked = computeIpRiskScore({
    local: { torExit: true, spamhausMatch: "Spamhaus DROP", cloudMatch: null },
    geo: { countryCode: "US", org: "Unknown" },
    ptr: null,
  });
  assert.equal(blocked.verdict, "BLOCK");
  assert.ok(blocked.riskScore >= 85);

  const residential = computeIpRiskScore({
    local: { torExit: false, spamhausMatch: null, cloudMatch: null },
    geo: { countryCode: "US", org: "Comcast Cable" },
    ptr: "c-73-15-10-1.hsd1.ca.comcast.net",
  });
  assert.equal(residential.verdict, "ALLOW");
  assert.equal(residential.riskScore, 0);
});

test("ZIP builder and 5-chain USDC/USDT log verifier + HMAC token", () => {
  const fullZip = buildZipBuffer();
  const sampleZip = buildSampleZipBuffer();
  assert.equal(fullZip.subarray(0, 4).toString("hex"), "504b0304");
  assert.equal(sampleZip.subarray(0, 4).toString("hex"), "504b0304");

  const token = signKitToken({ chain: "arbitrum", txHash: "0x" + "a".repeat(64), tokenSymbol: "USDT", amountUsd: 19 });
  const verified = verifyKitToken(token);
  assert.equal(verified.valid, true);
  assert.equal(verified.payload.token, "USDT");

  const usdtTopicTo = "0x000000000000000000000000" + PAY_TO_ADDRESS.slice(2).toLowerCase();
  const hit = evaluateReceiptLogs(
    [
      {
        address: EVM_PAYMENT_CHAINS.arbitrum.tokens.USDT.address,
        topics: [
          "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
          "0x" + "0".repeat(64),
          usdtTopicTo,
        ],
        data: "0x" + (19_000_000).toString(16),
      },
    ],
    EVM_PAYMENT_CHAINS.arbitrum
  );
  assert.equal(hit.matched, true);
  assert.equal(hit.tokenSymbol, "USDT");
});

test("MCP tools have full readOnlyHint annotations and strict schemas", async () => {
  assert.equal(MCP_TOOLS.length, 6);
  for (const t of MCP_TOOLS) {
    assert.equal(t.annotations?.readOnlyHint, true);
    assert.equal(t.annotations?.destructiveHint, false);
    assert.equal(t.inputSchema?.additionalProperties, false);
  }
  const initResp = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "initialize" });
  assert.equal(initResp.result.serverInfo.name, "ippulse-x402");

  const sampleResp = await handleMcpRequest({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "batch_screen_ips", arguments: { sample: true } },
  });
  assert.ok(sampleResp.result.structuredContent.summary.uniqueScreened >= 2);
});

test("HTTP router serves 200 discovery/UI, 402-first x402, and HEAD", async () => {
  const srv = http.createServer((req, res) => routeRequest(req, res));
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    const html = await home.text();
    assert.ok(html.includes("dashboard.psyverse.fun/tracker.js"));
    assert.ok(html.includes("og.png"));

    const head = await fetch(`${base}/`, { method: "HEAD" });
    assert.equal(head.status, 200);

    const x402Json = await (await fetch(`${base}/.well-known/x402.json`)).json();
    assert.deepEqual(x402Json.resources, [
      `${base}/api/ip/intel`,
      `${base}/api/ip/risk`,
      `${base}/api/ip/batch`,
    ]);
    assert.ok(Array.isArray(x402Json.accepts));

    const paidIntel = await fetch(`${base}/api/ip/intel`);
    assert.equal(paidIntel.status, 402);
    assert.ok(paidIntel.headers.get("payment-required"));

    const paidBatch = await fetch(`${base}/api/ip/batch`, { method: "POST", body: "{}" });
    assert.equal(paidBatch.status, 402);

    const privPaid = await fetch(`${base}/api/ip/intel?ip=127.0.0.1`, {
      headers: { "PAYMENT-SIGNATURE": "eyJ0ZXN0IjoxfQ==" },
    });
    assert.equal(privPaid.status, 400);

    const sampleIntel = getSampleIntel();
    const sampleRisk = getSampleRisk();
    const sampleBatch = getSampleBatch();
    assert.ok(sampleIntel.auditReceipt.startsWith("sha256:"));
    assert.ok(sampleRisk.network.reversePtr);
    assert.ok(sampleBatch.results.length === 2);
  } finally {
    srv.close();
  }
});

test("CLI --sample and --stdio work cleanly", () => {
  const cliSample = spawnSync(process.execPath, ["bin/cli.mjs", "--sample"], { encoding: "utf8" });
  assert.equal(cliSample.status, 0);
  const parsed = JSON.parse(cliSample.stdout);
  assert.ok(parsed.intel.ip === "8.8.8.8");

  const stdio = spawnSync(process.execPath, ["bin/cli.mjs", "--stdio"], {
    input: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list" }) + "\n",
    encoding: "utf8",
  });
  assert.equal(stdio.status, 0);
  const rpc = JSON.parse(stdio.stdout.trim());
  assert.equal(rpc.result.tools.length, 6);
  assert.ok(renderHomePage().includes("IpPulse x402"));
});
