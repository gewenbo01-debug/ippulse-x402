/**
 * Zero-API-key IP Geolocation, ASN/BGP, Cloud/Tor/Spamhaus CIDR & Fraud Risk Engine.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import {
  DEFAULT_SAMPLE_BATCH_IPS,
  DEFAULT_SAMPLE_CLOUD_IP,
  DEFAULT_SAMPLE_IP,
  OFAC_HIGH_RISK_COUNTRIES,
} from "./config.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const INDEX_PATH = path.resolve(__dirname, "..", "data", "ip-intel-index.json.gz");

let cachedIndex = null;
const responseCache = new Map();
const CACHE_TTL_MS = 60_000;

export function loadIpIndex() {
  if (cachedIndex) return cachedIndex;
  const gz = fs.readFileSync(INDEX_PATH);
  const jsonText = zlib.gunzipSync(gz).toString("utf8");
  const parsed = JSON.parse(jsonText);
  const torSet = new Set(parsed.torExitInts || []);
  cachedIndex = {
    version: parsed.version || "1.0.0",
    generatedAt: parsed.generatedAt || null,
    counts: parsed.counts || {},
    torSet,
    spamhaus: parsed.spamhaus || [],
    cloud: parsed.cloud || [],
  };
  return cachedIndex;
}

export function ipv4ToInt(ip) {
  const parts = String(ip).trim().split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    val = val * 256 + n;
  }
  return val >>> 0;
}

export function isNonPublicIpv4(ip) {
  const n = ipv4ToInt(ip);
  if (n === null) return { nonPublic: true, reason: "Invalid IPv4 syntax" };
  const a = (n >>> 24) & 0xff;
  const b = (n >>> 16) & 0xff;
  if (a === 0) return { nonPublic: true, reason: "0.0.0.0/8 current-network bogon" };
  if (a === 10) return { nonPublic: true, reason: "10.0.0.0/8 RFC1918 private space" };
  if (a === 100 && b >= 64 && b <= 127) return { nonPublic: true, reason: "100.64.0.0/10 CGNAT space" };
  if (a === 127) return { nonPublic: true, reason: "127.0.0.0/8 loopback space" };
  if (a === 169 && b === 254) return { nonPublic: true, reason: "169.254.0.0/16 link-local metadata space" };
  if (a === 172 && b >= 16 && b <= 31) return { nonPublic: true, reason: "172.16.0.0/12 RFC1918 private space" };
  if (a === 192 && b === 168) return { nonPublic: true, reason: "192.168.0.0/16 RFC1918 private space" };
  if (a === 192 && b === 0 && ((n >>> 8) & 0xff) === 0) return { nonPublic: true, reason: "192.0.0.0/24 IETF reserved" };
  if (a === 192 && b === 0 && ((n >>> 8) & 0xff) === 2) return { nonPublic: true, reason: "192.0.2.0/24 TEST-NET-1" };
  if (a === 198 && (b === 18 || b === 19)) return { nonPublic: true, reason: "198.18.0.0/15 benchmark space" };
  if (a === 198 && b === 51 && ((n >>> 8) & 0xff) === 100) return { nonPublic: true, reason: "198.51.100.0/24 TEST-NET-2" };
  if (a === 203 && b === 0 && ((n >>> 8) & 0xff) === 113) return { nonPublic: true, reason: "203.0.113.0/24 TEST-NET-3" };
  if (a >= 224) return { nonPublic: true, reason: "224.0.0.0/4 multicast/reserved space" };
  return { nonPublic: false, reason: null };
}

export function isNonPublicIpv6(ip) {
  const s = String(ip).trim().toLowerCase();
  if (s === "::1" || s === "::" || s.startsWith("fe80:") || s.startsWith("fc") || s.startsWith("fd") || s.startsWith("ff")) {
    return { nonPublic: true, reason: "Non-routable/private IPv6 address" };
  }
  if (s.startsWith("::ffff:")) {
    const v4 = s.slice(7);
    if (net.isIPv4(v4)) return isNonPublicIpv4(v4);
  }
  return { nonPublic: false, reason: null };
}

export function normalizeIp(raw) {
  let s = String(raw || "").trim();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  if (s.includes("%")) s = s.split("%")[0];
  return s;
}

export function validatePublicIp(raw) {
  const ip = normalizeIp(raw);
  if (!ip) return "Missing required 'ip' parameter (e.g. 8.8.8.8)";
  const ver = net.isIP(ip);
  if (ver === 0) return `Invalid IP address syntax: ${ip}`;
  if (ver === 4) {
    const chk = isNonPublicIpv4(ip);
    if (chk.nonPublic) return `Non-public IPv4 rejected before settlement: ${chk.reason}`;
  } else if (ver === 6) {
    const chk = isNonPublicIpv6(ip);
    if (chk.nonPublic) return `Non-public IPv6 rejected before settlement: ${chk.reason}`;
  }
  return null;
}

export function validateBatchIps(ips) {
  if (!Array.isArray(ips) || ips.length === 0) {
    return "Missing required 'ips' array (1 to 25 public IPv4/IPv6 addresses)";
  }
  if (ips.length > 25) {
    return "Batch limit exceeded: maximum 25 IPs per call";
  }
  for (const item of ips) {
    const err = validatePublicIp(item);
    if (err) return err;
  }
  return null;
}

function findIntervalLabel(intervals, ipInt) {
  let lo = 0;
  let hi = intervals.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const [start, end, label] = intervals[mid];
    if (ipInt < start) {
      hi = mid - 1;
    } else if (ipInt > end) {
      lo = mid + 1;
    } else {
      return { matched: true, label, rangeStart: start, rangeEnd: end };
    }
  }
  return { matched: false, label: null };
}

export function lookupLocalIntel(ip) {
  const idx = loadIpIndex();
  const ver = net.isIP(ip);
  if (ver !== 4) {
    return {
      ipVersion: ver,
      torExit: false,
      spamhausMatch: null,
      cloudMatch: null,
      indexCounts: idx.counts,
      indexGeneratedAt: idx.generatedAt,
    };
  }
  const ipInt = ipv4ToInt(ip);
  const torExit = idx.torSet.has(ipInt);
  const spam = findIntervalLabel(idx.spamhaus, ipInt);
  const cloud = findIntervalLabel(idx.cloud, ipInt);
  return {
    ipVersion: 4,
    torExit,
    spamhausMatch: spam.matched ? spam.label : null,
    cloudMatch: cloud.matched ? cloud.label : null,
    indexCounts: idx.counts,
    indexGeneratedAt: idx.generatedAt,
  };
}

async function fetchJsonWithTimeout(url, headers = {}, timeoutMs = 4500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      headers: { "User-Agent": "IpPulseX402/1.0 (+https://ippulse.psyverse.fun)", ...headers },
      signal: controller.signal,
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return await resp.json();
  } finally {
    clearTimeout(timer);
  }
}

async function fetchReversePtr(ip) {
  if (net.isIP(ip) !== 4) return null;
  const rev = ip.split(".").reverse().join(".") + ".in-addr.arpa";
  try {
    const data = await fetchJsonWithTimeout(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(rev)}&type=PTR`,
      { Accept: "application/dns-json" },
      3000
    );
    const ans = (data.Answer || []).find((a) => a.type === 12 && a.data);
    return ans ? String(ans.data).replace(/\.$/, "") : null;
  } catch {
    return null;
  }
}

async function fetchUpstreamGeoAsn(ip) {
  // Primary: ipwho.is (zero-key geo + ASN + timezone)
  try {
    const d = await fetchJsonWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, {}, 4500);
    if (d && d.success !== false) {
      return {
        provider: "ipwho.is",
        countryCode: d.country_code || null,
        country: d.country || null,
        region: d.region || null,
        city: d.city || null,
        latitude: d.latitude ?? null,
        longitude: d.longitude ?? null,
        timezone: d.timezone?.id || null,
        asn: d.connection?.asn ? `AS${d.connection.asn}` : null,
        org: d.connection?.org || d.connection?.isp || null,
        isp: d.connection?.isp || null,
        domain: d.connection?.domain || null,
      };
    }
  } catch {
    // Fallback to RIPEstat
  }

  // Fallback: RIPEstat prefix-overview + RIR RDAP
  let asn = null;
  let org = null;
  let block = null;
  try {
    const ripe = await fetchJsonWithTimeout(
      `https://stat.ripe.net/data/prefix-overview/data.json?resource=${encodeURIComponent(ip)}`,
      {},
      4500
    );
    const asns = ripe?.data?.asns || [];
    if (asns.length > 0) {
      asn = `AS${asns[0].asn}`;
      org = asns[0].holder || null;
    }
    block = ripe?.data?.resource || null;
  } catch {
    // Fallback RDAP ARIN
  }

  let countryCode = null;
  let rdapName = null;
  try {
    const rdap = await fetchJsonWithTimeout(`https://rdap.arin.net/registry/ip/${encodeURIComponent(ip)}`, {}, 4000);
    countryCode = rdap?.country || null;
    rdapName = rdap?.name || null;
  } catch {
    // ignore
  }

  return {
    provider: asn ? "ripestat+rdap" : "local-cidr-only",
    countryCode,
    country: null,
    region: null,
    city: null,
    latitude: null,
    longitude: null,
    timezone: null,
    asn,
    org: org || rdapName,
    isp: org || rdapName,
    domain: null,
    announcedPrefix: block,
  };
}

function classifyHostnameAndOrg(ptr, org, cloudMatch) {
  const hay = `${ptr || ""} ${org || ""}`.toLowerCase();
  const isHostingKeywords =
    /\b(amazon|aws|ec2|google|gcp|azure|microsoft|cloudflare|digitalocean|hetzner|ovh|linode|akamai|vultr|oracle|fastly|datacamp|m247|choopa|leaseweb|contabo|colo|vps|hosting|server|cloud|cdn|proxy|vpn)\b/i.test(
      hay
    );
  const isResidentialKeywords =
    /\b(comcast|verizon|at&t|att|charter|spectrum|cox|bt|virgin|telefonica|orange|deutsche telekom|vodafone|telstra|rogers|bell|shaw|fiber|fios|dsl|cable|broadband|cpe|dynamic|pool|res)\b/i.test(
      hay
    );

  const isDatacenter = Boolean(cloudMatch) || isHostingKeywords;
  const networkType = isDatacenter ? "hosting_datacenter" : isResidentialKeywords ? "residential_isp" : "unknown";
  return { isDatacenter, isResidential: isResidentialKeywords && !isDatacenter, networkType };
}

export function computeIpRiskScore({ local, geo, ptr }) {
  let score = 0;
  const signals = [];

  if (local.spamhausMatch) {
    score += 85;
    signals.push({ code: "SPAMHAUS_DROP_HIJACKED", severity: "CRITICAL", points: 85, detail: local.spamhausMatch });
  }
  if (local.torExit) {
    score += 70;
    signals.push({ code: "TOR_EXIT_NODE", severity: "HIGH", points: 70, detail: "Official Tor Project bulk exit list match" });
  }

  const netClass = classifyHostnameAndOrg(ptr, geo.org, local.cloudMatch);
  if (netClass.isDatacenter) {
    score += 30;
    signals.push({
      code: "CLOUD_OR_DATACENTER_HOST",
      severity: "MEDIUM",
      points: 30,
      detail: local.cloudMatch || geo.org || ptr || "Datacenter / hosting ASN",
    });
  }

  const cc = String(geo.countryCode || "").toUpperCase();
  if (cc && OFAC_HIGH_RISK_COUNTRIES.has(cc)) {
    score += 25;
    signals.push({
      code: "OFAC_HIGH_RISK_JURISDICTION",
      severity: "HIGH",
      points: 25,
      detail: `Jurisdiction ${cc} flagged for sanctions/compliance review`,
    });
  }

  if (!ptr && !netClass.isResidential) {
    score += 10;
    signals.push({ code: "NO_REVERSE_PTR", severity: "LOW", points: 10, detail: "No reverse DNS PTR record" });
  }

  if (netClass.isResidential && !local.torExit && !local.spamhausMatch) {
    score = Math.max(0, score - 10);
    signals.push({ code: "RESIDENTIAL_ISP_PTR", severity: "INFO", points: -10, detail: "Broadband / residential ISP signal" });
  }

  score = Math.min(100, Math.max(0, score));
  const verdict = score >= 75 ? "BLOCK" : score >= 35 ? "CHALLENGE" : "ALLOW";
  const riskTier = score >= 75 ? "CRITICAL" : score >= 50 ? "HIGH" : score >= 35 ? "MEDIUM" : "LOW";
  const grade = score < 20 ? "A" : score < 40 ? "B" : score < 70 ? "C" : "D";

  return {
    riskScore: score,
    verdict,
    riskTier,
    grade,
    networkType: netClass.networkType,
    isDatacenter: netClass.isDatacenter,
    isTorExit: local.torExit,
    isSpamhausListed: Boolean(local.spamhausMatch),
    ofacJurisdictionFlag: Boolean(cc && OFAC_HIGH_RISK_COUNTRIES.has(cc)),
    signals,
  };
}

function makeAuditReceipt(payload) {
  const canonical = JSON.stringify({
    ip: payload.ip,
    asn: payload.network?.asn || null,
    countryCode: payload.location?.countryCode || null,
    riskScore: payload.risk?.riskScore,
    verdict: payload.risk?.verdict,
    tor: payload.risk?.isTorExit,
    spamhaus: payload.risk?.isSpamhausListed,
  });
  return "sha256:" + crypto.createHash("sha256").update(canonical).digest("hex");
}

export async function inspectIpIntel(rawIp, { includePtr = false } = {}) {
  const err = validatePublicIp(rawIp);
  if (err) throw new Error(err);
  const ip = normalizeIp(rawIp);
  const cacheKey = `${ip}:${includePtr ? "risk" : "intel"}`;
  const hit = responseCache.get(cacheKey);
  if (hit && Date.now() - hit.ts < CACHE_TTL_MS) {
    return { ...hit.data, cached: true };
  }

  const local = lookupLocalIntel(ip);
  const [geo, ptr] = await Promise.all([
    fetchUpstreamGeoAsn(ip),
    includePtr ? fetchReversePtr(ip) : Promise.resolve(null),
  ]);
  const risk = computeIpRiskScore({ local, geo, ptr });

  const out = {
    ip,
    ipVersion: local.ipVersion,
    location: {
      countryCode: geo.countryCode,
      country: geo.country,
      region: geo.region,
      city: geo.city,
      latitude: geo.latitude,
      longitude: geo.longitude,
      timezone: geo.timezone,
    },
    network: {
      asn: geo.asn,
      org: geo.org,
      isp: geo.isp,
      domain: geo.domain,
      cloudProvider: local.cloudMatch,
      ...(includePtr ? { reversePtr: ptr } : {}),
    },
    threatFeeds: {
      torExitNode: local.torExit,
      spamhausDrop: local.spamhausMatch,
      indexCounts: local.indexCounts,
      indexGeneratedAt: local.indexGeneratedAt,
    },
    risk,
    upstreamProvider: geo.provider,
    cached: false,
    checkedAt: new Date().toISOString(),
  };
  out.auditReceipt = makeAuditReceipt(out);

  responseCache.set(cacheKey, { ts: Date.now(), data: out });
  return out;
}

export async function screenIpRisk(rawIp) {
  return inspectIpIntel(rawIp, { includePtr: true });
}

export async function batchScreenIps(rawIps) {
  const err = validateBatchIps(rawIps);
  if (err) throw new Error(err);
  const unique = [...new Set(rawIps.map((x) => normalizeIp(x)))];
  const results = await Promise.all(unique.map((ip) => inspectIpIntel(ip, { includePtr: true })));
  const summary = {
    totalRequested: rawIps.length,
    uniqueScreened: results.length,
    allowCount: results.filter((r) => r.risk.verdict === "ALLOW").length,
    challengeCount: results.filter((r) => r.risk.verdict === "CHALLENGE").length,
    blockCount: results.filter((r) => r.risk.verdict === "BLOCK").length,
    torExitCount: results.filter((r) => r.risk.isTorExit).length,
    spamhausCount: results.filter((r) => r.risk.isSpamhausListed).length,
    datacenterCount: results.filter((r) => r.risk.isDatacenter).length,
  };
  return {
    summary,
    results,
    checkedAt: new Date().toISOString(),
  };
}

export function getSampleIntel() {
  const local = lookupLocalIntel(DEFAULT_SAMPLE_IP);
  const geo = {
    provider: "sample-calibrated",
    countryCode: "US",
    country: "United States",
    region: "California",
    city: "Mountain View",
    latitude: 37.386,
    longitude: -122.0838,
    timezone: "America/Los_Angeles",
    asn: "AS15169",
    org: "Google LLC",
    isp: "Google LLC",
    domain: "google.com",
  };
  const risk = computeIpRiskScore({ local, geo, ptr: "dns.google" });
  const out = {
    ip: DEFAULT_SAMPLE_IP,
    ipVersion: 4,
    location: {
      countryCode: geo.countryCode,
      country: geo.country,
      region: geo.region,
      city: geo.city,
      latitude: geo.latitude,
      longitude: geo.longitude,
      timezone: geo.timezone,
    },
    network: {
      asn: geo.asn,
      org: geo.org,
      isp: geo.isp,
      domain: geo.domain,
      cloudProvider: local.cloudMatch,
    },
    threatFeeds: {
      torExitNode: local.torExit,
      spamhausDrop: local.spamhausMatch,
      indexCounts: local.indexCounts,
      indexGeneratedAt: local.indexGeneratedAt,
    },
    risk,
    upstreamProvider: "sample-calibrated",
    sample: true,
    checkedAt: new Date().toISOString(),
  };
  out.auditReceipt = makeAuditReceipt(out);
  return out;
}

export function getSampleRisk() {
  const local = lookupLocalIntel(DEFAULT_SAMPLE_CLOUD_IP);
  const geo = {
    provider: "sample-calibrated",
    countryCode: "US",
    country: "United States",
    region: "Virginia",
    city: "Ashburn",
    latitude: 39.0438,
    longitude: -77.4874,
    timezone: "America/New_York",
    asn: "AS16509",
    org: "Amazon.com, Inc.",
    isp: "Amazon Data Services NoVa",
    domain: "amazon.com",
  };
  const ptr = "ec2-52-94-236-248.compute-1.amazonaws.com";
  const risk = computeIpRiskScore({ local, geo, ptr });
  const out = {
    ip: DEFAULT_SAMPLE_CLOUD_IP,
    ipVersion: 4,
    location: {
      countryCode: geo.countryCode,
      country: geo.country,
      region: geo.region,
      city: geo.city,
      latitude: geo.latitude,
      longitude: geo.longitude,
      timezone: geo.timezone,
    },
    network: {
      asn: geo.asn,
      org: geo.org,
      isp: geo.isp,
      domain: geo.domain,
      cloudProvider: local.cloudMatch || "AWS AMAZON (us-east-1)",
      reversePtr: ptr,
    },
    threatFeeds: {
      torExitNode: local.torExit,
      spamhausDrop: local.spamhausMatch,
      indexCounts: local.indexCounts,
      indexGeneratedAt: local.indexGeneratedAt,
    },
    risk,
    upstreamProvider: "sample-calibrated",
    sample: true,
    checkedAt: new Date().toISOString(),
  };
  out.auditReceipt = makeAuditReceipt(out);
  return out;
}

export function getSampleBatch() {
  const s1 = getSampleIntel();
  const s2 = getSampleRisk();
  return {
    summary: {
      totalRequested: DEFAULT_SAMPLE_BATCH_IPS.length,
      uniqueScreened: 2,
      allowCount: 1,
      challengeCount: 1,
      blockCount: 0,
      torExitCount: 0,
      spamhausCount: 0,
      datacenterCount: 2,
    },
    results: [s1, s2],
    sample: true,
    checkedAt: new Date().toISOString(),
  };
}
