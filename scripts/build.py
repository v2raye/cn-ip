#!/usr/bin/env python3
"""Build mainland China IPv4 & IPv6 intersection lists.

Sources:
1. IPLocate.io free IP-to-Country database (CC BY-SA 4.0)
   https://github.com/iplocate/ip-address-databases
2. china-operator-ip (MIT)
   https://github.com/gaoyifan/china-operator-ip

Output:
Exact mathematical intersection (IPLocate CN ∩ china-operator-ip),
restricted to globally routable space (IPv6 2000::/3 minus IANA special-purpose
blocks; IPv4 minus RFC 6890 special-purpose blocks), with adjacent CIDRs collapsed,
dynamic count/coverage/churn thresholds enforced against the previous baseline,
and upstream freshness monitoring.
"""

from __future__ import annotations

import argparse
import csv
import email.utils
import hashlib
import io
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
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
OPERATOR_COMMIT_API_URL = (
    "https://api.github.com/repos/gaoyifan/china-operator-ip/commits/ip-lists"
)
MAX_API_BYTES = 1 * 1024 * 1024

CHUNK_SIZE = 65_536
MAX_ZIP_BYTES = 50 * 1024 * 1024
MAX_CSV_BYTES = 120 * 1024 * 1024
MAX_TEXT_BYTES = 10 * 1024 * 1024
TARGET_CSV_PATTERN = re.compile(r"^ip-to-country(?:-(\d{8}))?\.csv$", re.IGNORECASE)
MAX_UPSTREAM_AGE_HOURS = 72

# RFC 6890 / IANA IPv4 Special-Purpose Address Registry (non-globally-reachable)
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

# IPv6 policy: allowlist IANA Global Unicast Address Space (2000::/3),
# then exclude IANA Special-Purpose non-globally-routable blocks inside 2000::/3.
# This inherently excludes ::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96,
# 64:ff9b:1::/48, 100::/64, 5f00::/16, fc00::/7, fe80::/10, ff00::/8, etc.
ALLOWED_V6_GUA = ("2000::/3",)
RESERVED_V6_IN_GUA = (
    "2001::/23",      # IETF Protocol Assignments (Teredo, Benchmarking, ORCHID, etc.)
    "2001:db8::/32",  # Documentation (RFC 3849)
    "2002::/16",      # 6to4 (RFC 3056 / RFC 7526)
    "3fff::/20",      # Documentation (RFC 9637)
)

FORBIDDEN_TEST_IPS = (
    "0.0.0.1",
    "10.0.0.1",
    "100.64.0.1",
    "127.0.0.1",
    "169.254.1.1",
    "172.16.0.1",
    "192.168.1.1",
    "1.1.1.1",
    "8.8.8.8",
    "149.154.167.50",
    "::1",
    "64:ff9b::1",
    "64:ff9b:1::1",
    "100::1",
    "2001:db8::1",
    "2002:0102:0304::1",
    "3fff::1",
    "5f00::1",
    "fc00::1",
    "fe80::1",
    "ff02::1",
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
)

# Static sanity floors
MIN_V4_CIDRS = 1000
MIN_V4_IPS = 150_000_000
MIN_V6_CIDRS = 500
MIN_V6_IPS = 1 << 96  # At least equivalent to a /32

# Dynamic delta and symmetric-difference churn limits against the baseline
MAX_V4_IP_DELTA = 0.05     # ±5% net IPv4 address count
MAX_V4_CHURN = 0.05        # 5% IPv4 address-set churn (added + removed) / old
MAX_V4_CIDR_DELTA = 0.15   # ±15% IPv4 CIDR count
MAX_V6_CIDR_DELTA = 0.15   # ±15% IPv6 CIDR count
MAX_V6_IP_DELTA = 0.15     # ±15% net IPv6 address coverage
MAX_V6_CHURN = 0.15        # 15% IPv6 address-set churn (added + removed) / old

HEADER_LINES = (
    "# Mainland China IP Intersection (IPLocate CN ∩ china-operator-ip)",
    "# IP address data powered by IPLocate.io (https://www.iplocate.io) under CC BY-SA 4.0",
    "# Operator BGP routes from gaoyifan/china-operator-ip under MIT",
)


class BoundedReader(io.RawIOBase):
    """Wrap a binary stream and fail if more than max_bytes are read."""

    def __init__(self, stream: io.BufferedIOBase, max_bytes: int, label: str) -> None:
        self._stream = stream
        self._max_bytes = max_bytes
        self._label = label
        self.total_read = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        chunk = self._stream.read(CHUNK_SIZE if size is None or size < 0 else size)
        if not chunk:
            return b""
        self.total_read += len(chunk)
        if self.total_read > self._max_bytes:
            raise ValueError(
                f"{self._label} exceeded maximum size limit ({self._max_bytes} bytes)"
            )
        return chunk

    def readinto(self, b: bytearray | memoryview) -> int:
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n


def read_limited_stream(stream: io.BufferedIOBase, max_bytes: int, label: str) -> bytes:
    buf = bytearray()
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError(f"{label} exceeded maximum size limit ({max_bytes} bytes)")
    return bytes(buf)


def parse_http_datetime(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def fetch_bytes(
    url: str,
    max_bytes: int,
    retries: int = 4,
    timeout: int = 60,
) -> tuple[bytes, str, datetime | None]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "v2raye-cn-ip/1.0", "Accept": "*/*"},
    )
    last_err: BaseException | None = None
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                content_length = resp.headers.get("Content-Length")
                if content_length and content_length.isdigit() and int(content_length) > max_bytes:
                    raise ValueError(
                        f"Download {url} Content-Length {content_length} exceeds limit {max_bytes}"
                    )
                last_mod = parse_http_datetime(resp.headers.get("Last-Modified"))
                data = read_limited_stream(resp, max_bytes, url)
            if not data:
                raise RuntimeError(f"Empty download from {url}")
            if data.startswith(b"version https://git-lfs.github.com/"):
                raise RuntimeError(f"Received Git LFS pointer instead of data: {url}")
            digest = hashlib.sha256(data).hexdigest()
            return data, digest, last_mod
        except ValueError:
            raise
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


def count_interval_addresses(intervals: list[tuple[int, int]]) -> int:
    return sum(hi - lo + 1 for lo, hi in merge_intervals(intervals))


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


def parse_cidr_lines(
    text: str, version: int
) -> list[ipaddress.IPv4Network] | list[ipaddress.IPv6Network]:
    nets = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        net = ipaddress.ip_network(line, strict=False)
        if net.version != version:
            raise ValueError(f"Expected IPv{version} CIDR, got {line}")
        nets.append(net)
    if not nets:
        raise ValueError(f"Empty IPv{version} CIDR input")
    return nets


def parse_mixed_cidr_lines(
    text: str,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        net = ipaddress.ip_network(line, strict=False)
        if net.version == 4:
            v4.append(net)
        else:
            v6.append(net)
    if not v4 or not v6:
        raise ValueError(f"Expected both IPv4 and IPv6 CIDRs, got v4={len(v4)}, v6={len(v6)}")
    return v4, v6


def parse_iplocate_cn_csv_stream(
    text_stream: io.TextIOBase,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    reader = csv.DictReader(text_stream)
    if (
        not reader.fieldnames
        or "network" not in reader.fieldnames
        or "country_code" not in reader.fieldnames
    ):
        raise ValueError(f"Unexpected IPLocate CSV header: {reader.fieldnames}")
    row_count = 0
    for row in reader:
        row_count += 1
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
    if row_count == 0 or (not v4 and not v6):
        raise ValueError("IPLocate CSV contained no CN records")
    return v4, v6


def parse_iplocate_cn_csv(
    csv_text: str,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    return parse_iplocate_cn_csv_stream(io.StringIO(csv_text))


def parse_iplocate_zip(
    zip_bytes: bytes,
    max_csv_bytes: int = MAX_CSV_BYTES,
    expected_pattern: re.Pattern[str] = TARGET_CSV_PATTERN,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network], str, datetime | None]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as err:
        raise ValueError(f"Invalid IPLocate ZIP archive: {err}") from err

    with zf:
        csv_infos = [
            info
            for info in zf.infolist()
            if not info.is_dir() and Path(info.filename).name.lower().endswith(".csv")
        ]
        if len(csv_infos) != 1:
            raise ValueError(
                f"Expected exactly 1 CSV in ZIP, found {[i.filename for i in csv_infos]}"
            )
        target = csv_infos[0]
        target_name = Path(target.filename).name
        match = expected_pattern.fullmatch(target_name)
        if not match:
            raise ValueError(
                f"Unexpected CSV filename in ZIP: {target.filename} (expected {expected_pattern.pattern})"
            )
        if target.file_size > max_csv_bytes:
            raise ValueError(
                f"Declared CSV size {target.file_size} exceeds limit {max_csv_bytes}"
            )
        csv_date: datetime | None = None
        if match.group(1):
            csv_date = datetime.strptime(match.group(1), "%Y%m%d").replace(tzinfo=timezone.utc)
        with zf.open(target, "r") as raw_member:
            bounded = BoundedReader(raw_member, max_csv_bytes, target.filename)
            text_stream = io.TextIOWrapper(
                io.BufferedReader(bounded), encoding="utf-8-sig", newline=""
            )
            v4, v6 = parse_iplocate_cn_csv_stream(text_stream)
            return v4, v6, target_name, csv_date


def parse_github_commit_timestamp(payload: bytes) -> datetime | None:
    try:
        data = json.loads(payload.decode("utf-8"))
        commit = data.get("commit", {})
        raw = (
            (commit.get("committer") or {}).get("date")
            or (commit.get("author") or {}).get("date")
        )
        if not raw:
            return None
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (UnicodeDecodeError, ValueError, TypeError, AttributeError):
        return None


def fetch_github_branch_timestamp(api_url: str, timeout: int = 20) -> datetime | None:
    headers = {
        "User-Agent": "v2raye-cn-ip/1.0",
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(api_url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = read_limited_stream(resp, MAX_API_BYTES, api_url)
        return parse_github_commit_timestamp(data)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None


def check_freshness(
    source_timestamps: dict[str, datetime | None],
    now: datetime | None = None,
    max_age_hours: int = MAX_UPSTREAM_AGE_HOURS,
) -> list[str]:
    current = now if now is not None else datetime.now(timezone.utc)
    limit = timedelta(hours=max_age_hours)
    warnings: list[str] = []
    for label, ts in source_timestamps.items():
        if ts is None:
            warnings.append(f"{label}: freshness cannot be verified")
            continue
        age = current - ts
        if age > limit:
            hours = age.total_seconds() / 3600
            warnings.append(
                f"{label} appears stale: timestamp {ts.strftime('%Y-%m-%d %H:%M UTC')} "
                f"({hours:.1f}h old, threshold {max_age_hours}h)"
            )
    return warnings


def compute_intersection(
    iplocate_v4: list[ipaddress.IPv4Network],
    iplocate_v6: list[ipaddress.IPv6Network],
    operator_v4: list[ipaddress.IPv4Network],
    operator_v6: list[ipaddress.IPv6Network],
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    res_v4 = nets_to_intervals([ipaddress.IPv4Network(x) for x in RESERVED_V4])
    allowed_v6 = nets_to_intervals([ipaddress.IPv6Network(x) for x in ALLOWED_V6_GUA])
    res_v6 = nets_to_intervals([ipaddress.IPv6Network(x) for x in RESERVED_V6_IN_GUA])

    inter_v4 = subtract_intervals(
        intersect_intervals(nets_to_intervals(iplocate_v4), nets_to_intervals(operator_v4)),
        res_v4,
    )
    inter_v6 = subtract_intervals(
        intersect_intervals(
            intersect_intervals(nets_to_intervals(iplocate_v6), nets_to_intervals(operator_v6)),
            allowed_v6,
        ),
        res_v6,
    )
    return intervals_to_nets(inter_v4, 4), intervals_to_nets(inter_v6, 6)


def check_delta(
    label: str, old_val: int, new_val: int, max_delta: float
) -> tuple[float, str | None]:
    if old_val <= 0:
        return 0.0, None
    ratio = (new_val - old_val) / old_val
    if abs(ratio) > max_delta:
        return (
            ratio,
            f"{label} changed by {ratio:+.2%} ({old_val:,} -> {new_val:,}), exceeding ±{max_delta:.0%}",
        )
    return ratio, None


def validate_outputs(
    v4: list[ipaddress.IPv4Network],
    v6: list[ipaddress.IPv6Network],
    baseline: tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]] | None = None,
    allow_large_change: bool = False,
) -> dict[str, float | int]:
    if len(v4) < MIN_V4_CIDRS:
        raise ValueError(f"IPv4 CIDR count too low: {len(v4)} < {MIN_V4_CIDRS}")
    total_v4_ips = sum(net.num_addresses for net in v4)
    if total_v4_ips < MIN_V4_IPS:
        raise ValueError(f"IPv4 total IP count too low: {total_v4_ips:,} < {MIN_V4_IPS:,}")
    if len(v6) < MIN_V6_CIDRS:
        raise ValueError(f"IPv6 CIDR count too low: {len(v6)} < {MIN_V6_CIDRS}")
    total_v6_ips = sum(net.num_addresses for net in v6)
    if total_v6_ips < MIN_V6_IPS:
        raise ValueError(f"IPv6 total address coverage too low: {total_v6_ips} < {MIN_V6_IPS}")

    for raw_ip in FORBIDDEN_TEST_IPS:
        addr = ipaddress.ip_address(raw_ip)
        nets = v4 if addr.version == 4 else v6
        if any(addr in net for net in nets):
            raise ValueError(f"Forbidden IP matched output: {raw_ip}")

    stats: dict[str, float | int] = {
        "v4_cidrs": len(v4),
        "v4_ips": total_v4_ips,
        "v6_cidrs": len(v6),
        "v6_ips": total_v6_ips,
    }

    if baseline is not None:
        old_v4, old_v6 = baseline
        old_v4_iv = nets_to_intervals(old_v4)
        new_v4_iv = nets_to_intervals(v4)
        old_v6_iv = nets_to_intervals(old_v6)
        new_v6_iv = nets_to_intervals(v6)

        old_v4_ips = count_interval_addresses(old_v4_iv)
        old_v6_ips = count_interval_addresses(old_v6_iv)
        v4_added = count_interval_addresses(subtract_intervals(new_v4_iv, old_v4_iv))
        v4_removed = count_interval_addresses(subtract_intervals(old_v4_iv, new_v4_iv))
        v6_added = count_interval_addresses(subtract_intervals(new_v6_iv, old_v6_iv))
        v6_removed = count_interval_addresses(subtract_intervals(old_v6_iv, new_v6_iv))

        v4_churn = (v4_added + v4_removed) / old_v4_ips if old_v4_ips > 0 else 0.0
        v6_churn = (v6_added + v6_removed) / old_v6_ips if old_v6_ips > 0 else 0.0

        stats.update(
            {
                "old_v4_cidrs": len(old_v4),
                "old_v4_ips": old_v4_ips,
                "old_v6_cidrs": len(old_v6),
                "old_v6_ips": old_v6_ips,
                "v4_added": v4_added,
                "v4_removed": v4_removed,
                "v4_churn": v4_churn,
                "v6_added": v6_added,
                "v6_removed": v6_removed,
                "v6_churn": v6_churn,
            }
        )

        checks = [
            ("v4_cidrs_delta", "IPv4 CIDR count", len(old_v4), len(v4), MAX_V4_CIDR_DELTA),
            ("v4_ips_delta", "IPv4 address count", old_v4_ips, total_v4_ips, MAX_V4_IP_DELTA),
            ("v6_cidrs_delta", "IPv6 CIDR count", len(old_v6), len(v6), MAX_V6_CIDR_DELTA),
            ("v6_ips_delta", "IPv6 address coverage", old_v6_ips, total_v6_ips, MAX_V6_IP_DELTA),
        ]
        violations: list[str] = []
        for key, label, old_val, new_val, limit in checks:
            ratio, err = check_delta(label, old_val, new_val, limit)
            stats[key] = ratio
            if err:
                violations.append(err)

        if v4_churn > MAX_V4_CHURN:
            violations.append(
                f"IPv4 address churn is {v4_churn:.2%} "
                f"(+{v4_added:,} / -{v4_removed:,} over {old_v4_ips:,}), exceeding {MAX_V4_CHURN:.0%}"
            )
        if v6_churn > MAX_V6_CHURN:
            violations.append(
                f"IPv6 address churn is {v6_churn:.2%} "
                f"(+{v6_added:,} / -{v6_removed:,}), exceeding {MAX_V6_CHURN:.0%}"
            )

        if violations:
            msg = "Dynamic threshold exceeded:\n  - " + "\n  - ".join(violations)
            if allow_large_change:
                print(f"WARNING (override enabled): {msg}")
            else:
                raise ValueError(
                    msg + "\nSet ALLOW_LARGE_CHANGE=1 or --allow-large-change to approve."
                )

    return stats


def render_outputs(
    v4: list[ipaddress.IPv4Network], v6: list[ipaddress.IPv6Network]
) -> dict[str, str]:
    v4_txt = [str(n) for n in v4]
    v6_txt = [str(n) for n in v6]
    v4_surge = [f"IP-CIDR,{n}" for n in v4]
    v6_surge = [f"IP-CIDR6,{n}" for n in v6]
    v4_surge_nr = [f"IP-CIDR,{n},no-resolve" for n in v4]
    v6_surge_nr = [f"IP-CIDR6,{n},no-resolve" for n in v6]
    header = list(HEADER_LINES)
    raw = {
        "cn-ip.txt": v4_txt + v6_txt,
        "surge-cn-ip.list": header + v4_surge + v6_surge,
        "surge-cn-ip-no-resolve.list": header + v4_surge_nr + v6_surge_nr,
    }
    return {name: "\n".join(lines) + "\n" for name, lines in raw.items()}


def write_outputs(
    out_dir: Path,
    v4: list[ipaddress.IPv4Network],
    v6: list[ipaddress.IPv6Network],
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    rendered = render_outputs(v4, v6)
    for name, content in rendered.items():
        (out_dir / name).write_text(content, encoding="utf-8")


def load_baseline(
    baseline_dir: Path,
    require_baseline: bool = False,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]] | None:
    combined_file = baseline_dir / "cn-ip.txt"
    if not combined_file.exists():
        if require_baseline:
            raise ValueError(f"Required baseline file missing: {combined_file}")
        return None
    return parse_mixed_cidr_lines(combined_file.read_text(encoding="utf-8"))


def verify_dist(dist_dir: Path) -> None:
    baseline = load_baseline(dist_dir, require_baseline=True)
    assert baseline is not None
    v4, v6 = baseline
    if v4 != list(ipaddress.collapse_addresses(v4)):
        raise ValueError("dist/cn-ip.txt IPv4 section is not canonically sorted/collapsed")
    if v6 != list(ipaddress.collapse_addresses(v6)):
        raise ValueError("dist/cn-ip.txt IPv6 section is not canonically sorted/collapsed")

    # Ensure no reserved/non-GUA ranges exist in committed dist files
    res_v4 = nets_to_intervals([ipaddress.IPv4Network(x) for x in RESERVED_V4])
    allowed_v6 = nets_to_intervals([ipaddress.IPv6Network(x) for x in ALLOWED_V6_GUA])
    res_v6 = nets_to_intervals([ipaddress.IPv6Network(x) for x in RESERVED_V6_IN_GUA])
    if intersect_intervals(nets_to_intervals(v4), res_v4):
        raise ValueError("dist/cn-ip.txt contains reserved IPv4 addresses")
    v6_iv = nets_to_intervals(v6)
    if subtract_intervals(v6_iv, allowed_v6) or intersect_intervals(v6_iv, res_v6):
        raise ValueError("dist/cn-ip.txt contains non-GUA or reserved IPv6 addresses")

    validate_outputs(v4, v6)
    expected = render_outputs(v4, v6)
    actual_files = {p.name for p in dist_dir.iterdir() if p.is_file()}
    if actual_files != set(expected):
        raise ValueError(
            f"Unexpected files in {dist_dir}: expected {sorted(expected)}, got {sorted(actual_files)}"
        )
    for name, content in expected.items():
        path = dist_dir / name
        if path.read_text(encoding="utf-8") != content:
            raise ValueError(f"Inconsistent serialization in {path}")
    print(f"Verified {dist_dir}: v4={len(v4)} CIDRs, v6={len(v6)} CIDRs (all {len(expected)} files consistent)")


def format_summary(
    stats: dict[str, float | int],
    digests: dict[str, str],
    upstream_counts: dict[str, int],
    csv_name: str = "",
    source_timestamps: dict[str, datetime | None] | None = None,
    freshness_warnings: list[str] | None = None,
) -> str:
    def fmt_row(label: str, cur_key: str, old_key: str, delta_key: str) -> str:
        cur = int(stats[cur_key])
        if old_key in stats:
            old = int(stats[old_key])
            delta = float(stats[delta_key])
            return f"| {label} | {old:,} | {cur:,} | {delta:+.2%} |"
        return f"| {label} | - | {cur:,} | initial |"

    def fmt_ts(ts: datetime | None) -> str:
        return ts.strftime("%Y-%m-%d %H:%M UTC") if ts is not None else "unknown"

    lines = [
        "## Mainland China IP Intersection Summary",
        "",
        "| Metric | Previous | Current | Delta |",
        "| --- | ---: | ---: | ---: |",
        fmt_row("IPv4 CIDRs", "v4_cidrs", "old_v4_cidrs", "v4_cidrs_delta"),
        fmt_row("IPv4 Addresses", "v4_ips", "old_v4_ips", "v4_ips_delta"),
        fmt_row("IPv6 CIDRs", "v6_cidrs", "old_v6_cidrs", "v6_cidrs_delta"),
        fmt_row("IPv6 Addresses (/128)", "v6_ips", "old_v6_ips", "v6_ips_delta"),
    ]
    if "v4_churn" in stats:
        lines.extend(
            [
                "",
                "### Address-Set Churn",
                "",
                "| Family | Added | Removed | Churn `(Added + Removed) / Previous` |",
                "| --- | ---: | ---: | ---: |",
                f"| IPv4 | +{int(stats['v4_added']):,} | -{int(stats['v4_removed']):,} | {float(stats['v4_churn']):.2%} |",
                f"| IPv6 (/128) | +{int(stats['v6_added']):,} | -{int(stats['v6_removed']):,} | {float(stats['v6_churn']):.2%} |",
            ]
        )

    ts_map = source_timestamps or {}
    iplocate_label = f"IPLocate CN (`{csv_name}`)" if csv_name else "IPLocate CN"
    lines.extend(
        [
            "",
            "### Upstream Sources",
            "",
            "| Source | Count | Updated | SHA-256 |",
            "| --- | --- | --- | --- |",
            f"| {iplocate_label} | v4={upstream_counts['iplocate_v4']:,}, v6={upstream_counts['iplocate_v6']:,} | {fmt_ts(ts_map.get('iplocate'))} | `{digests['iplocate']}` |",
            f"| china-operator-ip (IPv4) | {upstream_counts['op_v4']:,} | {fmt_ts(ts_map.get('operator'))} | `{digests['op_v4']}` |",
            f"| china-operator-ip (IPv6) | {upstream_counts['op_v6']:,} | {fmt_ts(ts_map.get('operator'))} | `{digests['op_v6']}` |",
            "",
        ]
    )

    if freshness_warnings:
        lines.append("### Freshness Warnings")
        lines.append("")
        for warn in freshness_warnings:
            lines.append(f"- ⚠️ {warn}")
        lines.append("")

    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build mainland China IPv4 & IPv6 intersection lists."
    )
    parser.add_argument("--out", type=Path, default=DIST, help="Output directory (default: dist/)")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Baseline directory for dynamic delta/churn checks (defaults to --out)",
    )
    parser.add_argument(
        "--require-baseline",
        action="store_true",
        help="Fail if baseline cn-ip.txt is missing instead of skipping dynamic checks",
    )
    parser.add_argument(
        "--allow-large-change",
        action="store_true",
        default=os.environ.get("ALLOW_LARGE_CHANGE", "").strip().lower() in ("1", "true", "yes"),
        help="Approve changes exceeding dynamic delta or churn thresholds",
    )
    parser.add_argument(
        "--verify-dist",
        action="store_true",
        help="Verify committed files in --out without downloading upstream data",
    )
    args = parser.parse_args()

    if args.verify_dist:
        verify_dist(args.out)
        return

    baseline_dir = args.baseline if args.baseline is not None else args.out
    baseline = load_baseline(baseline_dir, require_baseline=args.require_baseline)

    print("Downloading IPLocate ip-to-country.csv.zip ...")
    iplocate_zip, iplocate_sha, iplocate_http_ts = fetch_bytes(IPLOCATE_URL, MAX_ZIP_BYTES)
    iplocate_v4, iplocate_v6, csv_name, csv_date = parse_iplocate_zip(iplocate_zip)

    print("Downloading china-operator-ip china.txt and china6.txt ...")
    op_v4_bytes, op_v4_sha, op_v4_ts = fetch_bytes(OPERATOR_V4_URL, MAX_TEXT_BYTES)
    op_v6_bytes, op_v6_sha, op_v6_ts = fetch_bytes(OPERATOR_V6_URL, MAX_TEXT_BYTES)
    op_v4 = parse_cidr_lines(op_v4_bytes.decode("utf-8"), 4)
    op_v6 = parse_cidr_lines(op_v6_bytes.decode("utf-8"), 6)

    op_commit_ts = fetch_github_branch_timestamp(OPERATOR_COMMIT_API_URL)
    iplocate_ts = csv_date or iplocate_http_ts
    operator_ts = op_commit_ts or op_v4_ts or op_v6_ts

    freshness_warnings = check_freshness(
        {
            f"IPLocate ({csv_name})": iplocate_ts,
            "china-operator-ip (ip-lists)": operator_ts,
        }
    )
    for warn in freshness_warnings:
        print(f"::warning::{warn}")

    inter_v4, inter_v6 = compute_intersection(iplocate_v4, iplocate_v6, op_v4, op_v6)
    stats = validate_outputs(
        inter_v4,
        inter_v6,
        baseline=baseline,
        allow_large_change=args.allow_large_change,
    )
    write_outputs(args.out, inter_v4, inter_v6)

    summary = format_summary(
        stats,
        digests={"iplocate": iplocate_sha, "op_v4": op_v4_sha, "op_v6": op_v6_sha},
        upstream_counts={
            "iplocate_v4": len(iplocate_v4),
            "iplocate_v6": len(iplocate_v6),
            "op_v4": len(op_v4),
            "op_v6": len(op_v6),
        },
        csv_name=csv_name,
        source_timestamps={"iplocate": iplocate_ts, "operator": operator_ts},
        freshness_warnings=freshness_warnings,
    )
    print(summary)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with Path(summary_path).open("a", encoding="utf-8") as fh:
            fh.write(summary + "\n")


if __name__ == "__main__":
    main()
