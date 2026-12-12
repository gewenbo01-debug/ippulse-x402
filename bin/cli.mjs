#!/usr/bin/env node
/**
 * IpPulse x402 CLI & stdio MCP server.
 */

import readline from "node:readline";
import { DEFAULT_SAMPLE_BATCH_IPS, DEFAULT_SAMPLE_CLOUD_IP, DEFAULT_SAMPLE_IP } from "../src/config.js";
import {
  batchScreenIps,
  getSampleBatch,
  getSampleIntel,
  getSampleRisk,
  inspectIpIntel,
  screenIpRisk,
} from "../src/ipEngine.js";
import { handleMcpRequest } from "../src/mcp.js";

function getArg(flag) {
  const idx = process.argv.indexOf(flag);
  if (idx === -1) return null;
  const val = process.argv[idx + 1];
  return val && !val.startsWith("--") ? val : true;
}

async function runStdioMcp() {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const msg = JSON.parse(trimmed);
      const resp = await handleMcpRequest(msg);
      process.stdout.write(JSON.stringify(resp) + "\n");
    } catch (err) {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: err?.message || "Parse error" },
        }) + "\n"
      );
    }
  }
}

async function main() {
  if (process.argv.includes("--stdio")) {
    await runStdioMcp();
    return;
  }

  const sample = process.argv.includes("--sample");
  const ipArg = getArg("--ip");
  const riskArg = getArg("--risk");
  const batchArg = getArg("--batch");

  if (sample && !ipArg && !riskArg && !batchArg) {
    console.log(JSON.stringify({ intel: getSampleIntel(), risk: getSampleRisk(), batch: getSampleBatch() }, null, 2));
    return;
  }

  if (batchArg) {
    if (sample) {
      console.log(JSON.stringify(getSampleBatch(), null, 2));
      return;
    }
    const list =
      typeof batchArg === "string"
        ? batchArg.split(",").map((s) => s.trim()).filter(Boolean)
        : DEFAULT_SAMPLE_BATCH_IPS;
    console.log(JSON.stringify(await batchScreenIps(list), null, 2));
    return;
  }

  if (riskArg) {
    if (sample) {
      console.log(JSON.stringify(getSampleRisk(), null, 2));
      return;
    }
    const ip = typeof riskArg === "string" ? riskArg : DEFAULT_SAMPLE_CLOUD_IP;
    console.log(JSON.stringify(await screenIpRisk(ip), null, 2));
    return;
  }

  if (ipArg) {
    if (sample) {
      console.log(JSON.stringify(getSampleIntel(), null, 2));
      return;
    }
    const ip = typeof ipArg === "string" ? ipArg : DEFAULT_SAMPLE_IP;
    console.log(JSON.stringify(await inspectIpIntel(ip), null, 2));
    return;
  }

  console.log(
    JSON.stringify(
      {
        usage: "ippulse-x402 [--stdio] [--sample] [--ip 8.8.8.8] [--risk 52.94.236.248] [--batch 8.8.8.8,1.1.1.1]",
        sample: getSampleIntel(),
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(JSON.stringify({ error: err?.message || "CLI failed" }));
  process.exit(1);
});
