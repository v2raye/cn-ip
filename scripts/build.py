#!/usr/bin/env python3
"""Build mainland China IPv4 & IPv6 intersection lists.

Sources:
1. IPLocate.io free IP-to-Country database (CC BY-SA 4.0)
   https://github.com/iplocate/ip-address-databases
2. china-operator-ip (MIT)
   https://github.com/gaoyifan/china-operator-ip

Output:
Exact mathematical intersection (IPLocate CN ∩ china-operator-ip),
with reserved/non-global ranges stripped and adjacent CIDRs collapsed.
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"

IPLOCATE_URL = (
    "https://github.com/iplocate/ip-address-databases/raw/refs/heads/main/"
    "ip-to-country/ip-to-country.csv.zip"
)
OPERATOR_V4_URL = (
    "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt"
)
OPERATOR_V6_URL = (
    "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt"
)

RESERVED_V4 = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
)

RESERVED_V6 = (
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "100::/64",
    "2001::/23",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)

FORBIDDEN_TEST_IPS = (
    "10.0.0.1",
    "100.64.0.1",
    "127.0.0.1",
    "192.168.1.1",
    "1.1.1.1",
    "8.8.8.8",
    "149.154.167.50",
    "fc00::1",
    "fe80::1",
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
)

MIN_V4_CIDRS = 1000
MIN_V4_IPS = 150_000_000
MIN_V6_CIDRS = 500


def fetch_bytes(url: str, retries: int = 4, timeout: int = 60) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "v2raye-cn-ip/1.0", "Accept": "*/*"},
    )
    last_err: BaseException | None = None
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
            if data.startswith(b"version https://git-lfs.github.com/"):
                raise RuntimeError(f"Received Git LFS pointer instead of data: {url}")
            return data
        except (urllib.error.URLError, TimeoutError, OSError, RuntimeError) as err:
            last_err = err
            if attempt == retries:
                break
            time.sleep(3 * attempt)
    raise RuntimeError(f"Failed to download {url}: {last_err}")


def merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi + 1:
            if hi > prev_hi:
                merged[-1] = (prev_lo, hi)
        else:
            merged.append((lo, hi))
    return merged


def intersect_intervals(
    a: list[tuple[int, int]], b: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    ma = merge_intervals(a)
    mb = merge_intervals(b)
    out: list[tuple[int, int]] = []
    i = j = 0
    while i < len(ma) and j < len(mb):
        lo = max(ma[i][0], mb[j][0])
        hi = min(ma[i][1], mb[j][1])
        if lo <= hi:
            out.append((lo, hi))
        if ma[i][1] < mb[j][1]:
            i += 1
        else:
            j += 1
    return out


def subtract_intervals(
    source: list[tuple[int, int]], exclude: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    ms = merge_intervals(source)
    me = merge_intervals(exclude)
    if not ms or not me:
        return ms
    out: list[tuple[int, int]] = []
    j = 0
    for lo, hi in ms:
        cur = lo
        while j < len(me) and me[j][1] < cur:
            j += 1
        k = j
        while k < len(me) and me[k][0] <= hi:
            ex_lo, ex_hi = me[k]
            if ex_lo > cur:
                out.append((cur, ex_lo - 1))
            cur = max(cur, ex_hi + 1)
            if cur > hi:
                break
            k += 1
        if cur <= hi:
            out.append((cur, hi))
    return out


def nets_to_intervals(
    nets: list[ipaddress.IPv4Network] | list[ipaddress.IPv6Network],
) -> list[tuple[int, int]]:
    return [(int(n.network_address), int(n.broadcast_address)) for n in nets]


def intervals_to_nets(
    intervals: list[tuple[int, int]], version: int
) -> list[ipaddress.IPv4Network] | list[ipaddress.IPv6Network]:
    addr_cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    nets = []
    for lo, hi in merge_intervals(intervals):
        nets.extend(ipaddress.summarize_address_range(addr_cls(lo), addr_cls(hi)))
    return list(ipaddress.collapse_addresses(nets))


def parse_cidr_lines(text: str, version: int) -> list[ipaddress.IPv4Network] | list[ipaddress.IPv6Network]:
    nets = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        net = ipaddress.ip_network(line, strict=False)
        if net.version != version:
            raise ValueError(f"Expected IPv{version} CIDR, got {line}")
        nets.append(net)
    return nets


def parse_iplocate_cn_csv(csv_text: str) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    reader = csv.DictReader(io.StringIO(csv_text))
    if not reader.fieldnames or "network" not in reader.fieldnames or "country_code" not in reader.fieldnames:
        raise ValueError(f"Unexpected IPLocate CSV header: {reader.fieldnames}")
    for row in reader:
        if (row.get("country_code") or "").strip().upper() != "CN":
            continue
        raw_net = (row.get("network") or "").strip()
        if not raw_net:
            continue
        net = ipaddress.ip_network(raw_net, strict=False)
        if net.version == 4:
            v4.append(net)
        else:
            v6.append(net)
    return v4, v6


def extract_iplocate_csv(zip_bytes: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        csv_names = [name for name in zf.namelist() if name.lower().endswith(".csv")]
        if not csv_names:
            raise RuntimeError(f"No CSV file inside zip: {zf.namelist()}")
        return zf.read(csv_names[0]).decode("utf-8-sig")


def compute_intersection(
    iplocate_v4: list[ipaddress.IPv4Network],
    iplocate_v6: list[ipaddress.IPv6Network],
    operator_v4: list[ipaddress.IPv4Network],
    operator_v6: list[ipaddress.IPv6Network],
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    res_v4 = nets_to_intervals([ipaddress.IPv4Network(x) for x in RESERVED_V4])
    res_v6 = nets_to_intervals([ipaddress.IPv6Network(x) for x in RESERVED_V6])

    inter_v4 = subtract_intervals(
        intersect_intervals(nets_to_intervals(iplocate_v4), nets_to_intervals(operator_v4)),
        res_v4,
    )
    inter_v6 = subtract_intervals(
        intersect_intervals(nets_to_intervals(iplocate_v6), nets_to_intervals(operator_v6)),
        res_v6,
    )
    return intervals_to_nets(inter_v4, 4), intervals_to_nets(inter_v6, 6)


def validate_outputs(
    v4: list[ipaddress.IPv4Network], v6: list[ipaddress.IPv6Network]
) -> None:
    if len(v4) < MIN_V4_CIDRS:
        raise ValueError(f"IPv4 CIDR count too low: {len(v4)} < {MIN_V4_CIDRS}")
    total_v4_ips = sum(net.num_addresses for net in v4)
    if total_v4_ips < MIN_V4_IPS:
        raise ValueError(f"IPv4 total IP count too low: {total_v4_ips} < {MIN_V4_IPS}")
    if len(v6) < MIN_V6_CIDRS:
        raise ValueError(f"IPv6 CIDR count too low: {len(v6)} < {MIN_V6_CIDRS}")

    for raw_ip in FORBIDDEN_TEST_IPS:
        addr = ipaddress.ip_address(raw_ip)
        nets = v4 if addr.version == 4 else v6
        if any(addr in net for net in nets):
            raise ValueError(f"Forbidden IP matched output: {raw_ip}")


def write_outputs(
    out_dir: Path,
    v4: list[ipaddress.IPv4Network],
    v6: list[ipaddress.IPv6Network],
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    header = [
        "# Mainland China IP Intersection (IPLocate CN ∩ china-operator-ip)",
        "# IP address data powered by IPLocate.io (https://www.iplocate.io) under CC BY-SA 4.0",
        "# Operator BGP routes from gaoyifan/china-operator-ip under MIT",
    ]
    v4_txt = [str(n) for n in v4]
    v6_txt = [str(n) for n in v6]
    v4_surge = [f"IP-CIDR,{n},no-resolve" for n in v4]
    v6_surge = [f"IP-CIDR6,{n},no-resolve" for n in v6]

    files = {
        "cn-ipv4.txt": v4_txt,
        "cn-ipv6.txt": v6_txt,
        "cn-ip.txt": v4_txt + v6_txt,
        "surge-cn-ipv4.list": header + v4_surge,
        "surge-cn-ipv6.list": header + v6_surge,
        "surge-cn-ip.list": header + v4_surge + v6_surge,
    }
    for name, lines in files.items():
        (out_dir / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build mainland China IPv4 & IPv6 intersection lists.")
    parser.add_argument("--out", type=Path, default=DIST, help="Output directory (default: dist/)")
    args = parser.parse_args()

    print("Downloading IPLocate ip-to-country.csv.zip ...")
    iplocate_csv = extract_iplocate_csv(fetch_bytes(IPLOCATE_URL))
    iplocate_v4, iplocate_v6 = parse_iplocate_cn_csv(iplocate_csv)

    print("Downloading china-operator-ip china.txt and china6.txt ...")
    op_v4 = parse_cidr_lines(fetch_bytes(OPERATOR_V4_URL).decode("utf-8"), 4)
    op_v6 = parse_cidr_lines(fetch_bytes(OPERATOR_V6_URL).decode("utf-8"), 6)

    inter_v4, inter_v6 = compute_intersection(iplocate_v4, iplocate_v6, op_v4, op_v6)
    validate_outputs(inter_v4, inter_v6)
    write_outputs(args.out, inter_v4, inter_v6)

    v4_ips = sum(n.num_addresses for n in inter_v4)
    print(
        f"IPLocate CN: v4={len(iplocate_v4)}, v6={len(iplocate_v6)} | "
        f"china-operator-ip: v4={len(op_v4)}, v6={len(op_v6)}"
    )
    print(
        f"Intersection: v4={len(inter_v4)} CIDRs ({v4_ips:,} IPs), "
        f"v6={len(inter_v6)} CIDRs, total={len(inter_v4) + len(inter_v6)} CIDRs"
    )


if __name__ == "__main__":
    main()
