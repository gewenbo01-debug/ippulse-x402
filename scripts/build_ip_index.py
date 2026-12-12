#!/usr/bin/env python3
"""
Compile an ultra-fast, gzipped local IPv4 CIDR + Tor Exit intelligence index
from official live public feeds (zero API keys):
  - Tor Project bulk exit list
  - Spamhaus DROP & EDROP
  - Cloudflare official IPv4 ranges
  - Google Cloud official cloud.json
  - AWS official ip-ranges.json
  - GitHub official /meta (via gh CLI or public API)
"""

from __future__ import annotations

import gzip
import ipaddress
import json
import subprocess
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "data" / "ip-intel-index.json.gz"


def fetch_text(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "IpPulseIndexBuilder/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def ip_to_int(ip_str: str) -> int:
    return int(ipaddress.IPv4Address(ip_str))


def cidr_to_range(cidr: str) -> tuple[int, int] | None:
    try:
        net = ipaddress.IPv4Network(cidr.strip(), strict=False)
        return (int(net.network_address), int(net.broadcast_address))
    except Exception:
        return None


def merge_ranges(intervals: list[list]) -> list[list]:
    """Sort and merge overlapping IPv4 [start, end, label] intervals when label matches."""
    if not intervals:
        return []
    intervals.sort(key=lambda x: (x[0], x[1]))
    merged: list[list] = [intervals[0]]
    for start, end, label in intervals[1:]:
        prev = merged[-1]
        if start <= prev[1] + 1 and prev[2] == label:
            if end > prev[1]:
                prev[1] = end
        elif start <= prev[1] and prev[2] != label:
            # Keep both non-merged if different labels, or let narrower/later stand
            merged.append([start, end, label])
        else:
            merged.append([start, end, label])
    return merged


def main() -> None:
    # 1. Tor Exit Nodes
    tor_raw = fetch_text("https://check.torproject.org/torbulkexitlist")
    tor_ips: list[int] = []
    for line in tor_raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            tor_ips.append(ip_to_int(s))
        except Exception:
            continue
    tor_ips = sorted(set(tor_ips))

    # 2. Spamhaus DROP + EDROP
    spamhaus: list[list] = []
    for feed_name, url in [
        ("Spamhaus DROP", "https://www.spamhaus.org/drop/drop.txt"),
        ("Spamhaus EDROP", "https://www.spamhaus.org/drop/edrop.txt"),
    ]:
        txt = fetch_text(url)
        for line in txt.splitlines():
            clean = line.split(";")[0].strip()
            if not clean:
                continue
            r = cidr_to_range(clean)
            if r:
                spamhaus.append([r[0], r[1], feed_name])
    spamhaus = merge_ranges(spamhaus)

    # 3. Cloud Providers (AWS, GCP, Cloudflare, GitHub)
    cloud: list[list] = []

    cf_raw = fetch_text("https://www.cloudflare.com/ips-v4")
    for line in cf_raw.splitlines():
        r = cidr_to_range(line)
        if r:
            cloud.append([r[0], r[1], "Cloudflare"])

    gcp_data = json.loads(fetch_text("https://www.gstatic.com/ipranges/cloud.json"))
    for p in gcp_data.get("prefixes", []):
        cidr = p.get("ipv4Prefix")
        if cidr:
            r = cidr_to_range(cidr)
            if r:
                scope = p.get("scope", "global")
                cloud.append([r[0], r[1], f"Google Cloud ({scope})"])

    aws_data = json.loads(fetch_text("https://ip-ranges.amazonaws.com/ip-ranges.json"))
    for p in aws_data.get("prefixes", []):
        cidr = p.get("ip_prefix")
        if cidr:
            r = cidr_to_range(cidr)
            if r:
                region = p.get("region", "global")
                svc = p.get("service", "AMAZON")
                cloud.append([r[0], r[1], f"AWS {svc} ({region})"])

    try:
        gh_raw = subprocess.check_output(["gh", "api", "/meta"], text=True, timeout=15)
        gh_data = json.loads(gh_raw)
    except Exception:
        gh_data = json.loads(fetch_text("https://api.github.com/meta"))
    for key in ("hooks", "web", "api", "git", "actions"):
        for cidr in gh_data.get(key, []):
            if ":" in cidr:
                continue
            r = cidr_to_range(cidr)
            if r:
                cloud.append([r[0], r[1], f"GitHub ({key})"])

    cloud = merge_ranges(cloud)

    payload = {
        "version": "1.0.0",
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "counts": {
            "torExitNodes": len(tor_ips),
            "spamhausCidrs": len(spamhaus),
            "cloudCidrs": len(cloud),
        },
        "torExitInts": tor_ips,
        "spamhaus": spamhaus,
        "cloud": cloud,
    }

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    raw_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    with gzip.open(OUT_PATH, "wb", compresslevel=9) as fh:
        fh.write(raw_bytes)

    gz_size = OUT_PATH.stat().st_size
    print(f"Built {OUT_PATH} ({gz_size:,} B gz, {len(raw_bytes):,} B raw)")
    print("Counts:", json.dumps(payload["counts"]))


if __name__ == "__main__":
    main()
