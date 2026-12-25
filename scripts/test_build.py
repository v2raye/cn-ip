import io
import ipaddress
import random
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import build as b


def make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


class BuildTests(unittest.TestCase):
    def test_ipv6_special_and_non_gua_excluded(self):
        special = [
            "::/128",
            "::1/128",
            "::ffff:1.2.4.0/120",
            "64:ff9b::/96",
            "64:ff9b:1::/48",
            "100::/64",
            "2001::/23",
            "2001:db8::/32",
            "2002::/16",
            "3fff::/20",
            "5f00::/16",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ]
        valid = ["2408:8000::/20", "240e::/20"]
        nets = [ipaddress.IPv6Network(x) for x in special + valid]
        _, v6 = b.compute_intersection([], nets, [], nets)
        self.assertEqual([str(n) for n in v6], valid)

    def test_containment_partial_overlap_and_adjacent_boundaries(self):
        iplocate_v4 = [
            ipaddress.IPv4Network("1.2.0.0/22"),      # 1.2.0.0 - 1.2.3.255
            ipaddress.IPv4Network("1.2.4.0/24"),      # Adjacent to 1.2.0.0/22
            ipaddress.IPv4Network("10.0.0.0/8"),      # Private
            ipaddress.IPv4Network("0.0.0.0/8"),       # Lower boundary reserved
            ipaddress.IPv4Network("240.0.0.0/4"),     # Upper boundary reserved
        ]
        operator_v4 = [
            ipaddress.IPv4Network("1.2.2.0/24"),      # Contained
            ipaddress.IPv4Network("1.2.3.0/24"),      # Adjacent -> merges into 1.2.2.0/23
            ipaddress.IPv4Network("1.2.4.0/23"),      # Partial overlap -> only 1.2.4.0/24 matches
            ipaddress.IPv4Network("10.1.0.0/16"),     # Private
            ipaddress.IPv4Network("0.0.0.0/8"),
            ipaddress.IPv4Network("255.255.255.255/32"),
        ]
        iplocate_v6 = [ipaddress.IPv6Network("2408:8000::/20")]
        operator_v6 = [
            ipaddress.IPv6Network("2408:8000::/21"),
            ipaddress.IPv6Network("2408:8800::/21"),
        ]
        v4, v6 = b.compute_intersection(iplocate_v4, iplocate_v6, operator_v4, operator_v6)
        self.assertEqual([str(n) for n in v4], ["1.2.2.0/23", "1.2.4.0/24"])
        self.assertEqual([str(n) for n in v6], ["2408:8000::/20"])

    def test_randomized_intersection_matches_bruteforce_oracle(self):
        rng = random.Random(20261225)
        base_int = int(ipaddress.IPv4Address("1.2.0.0"))

        for _ in range(30):
            def random_nets():
                nets = []
                for _ in range(rng.randint(1, 12)):
                    prefix = rng.choice([26, 27, 28, 29, 30, 31, 32])
                    offset = rng.randint(0, 255)
                    net = ipaddress.IPv4Network(
                        (base_int + offset, prefix), strict=False
                    )
                    nets.append(net)
                return nets

            a = random_nets()
            c = random_nets()
            v4, _ = b.compute_intersection(a, [], c, [])

            set_a = {ip for net in a for ip in net}
            set_c = {ip for net in c for ip in net}
            expected_ips = set_a & set_c
            actual_ips = {ip for net in v4 for ip in net}
            self.assertEqual(actual_ips, expected_ips)
            self.assertEqual(v4, list(ipaddress.collapse_addresses(v4)))

    def test_empty_and_malformed_inputs(self):
        with self.assertRaises(ValueError):
            b.parse_cidr_lines("# only comment\n\n", 4)
        with self.assertRaises(ValueError):
            b.parse_cidr_lines("240e::/20\n", 4)
        with self.assertRaises(ValueError):
            b.parse_iplocate_cn_csv("bad_col,other\n1.2.4.0/24,CN\n")
        with self.assertRaises(ValueError):
            b.parse_iplocate_cn_csv("network,continent_code,country_code,country_name\n1.1.1.0/24,OC,AU,Australia\n")

    def test_zip_validation_and_size_limits(self):
        with self.assertRaises(ValueError):
            b.parse_iplocate_zip(b"not a zip")

        with self.assertRaises(ValueError):
            b.parse_iplocate_zip(make_zip({"wrong.csv": b"network,country_code\n1.2.4.0/24,CN\n"}))

        with self.assertRaises(ValueError):
            b.parse_iplocate_zip(
                make_zip({
                    "ip-to-country.csv": b"network,country_code\n1.2.4.0/24,CN\n",
                    "extra.csv": b"network,country_code\n1.2.4.0/24,CN\n",
                })
            )

        valid_csv = (
            b"network,continent_code,country_code,country_name\n"
            b"1.2.4.0/24,AS,CN,China\n"
            b"240e::/20,AS,CN,China\n"
        )
        for name in ("ip-to-country.csv", "ip-to-country-20261225.csv"):
            valid_zip = make_zip({name: valid_csv})
            v4, v6 = b.parse_iplocate_zip(valid_zip, max_csv_bytes=1024)
            self.assertEqual([str(n) for n in v4], ["1.2.4.0/24"])
            self.assertEqual([str(n) for n in v6], ["240e::/20"])

        # Enforces decompressed size ceiling
        with self.assertRaises(ValueError):
            b.parse_iplocate_zip(valid_zip, max_csv_bytes=20)

    def test_download_size_limit_and_lfs_rejection(self):
        with self.assertRaises(ValueError):
            b.read_limited_stream(io.BytesIO(b"x" * 100), max_bytes=50, label="test")

        class FakeResp(io.BytesIO):
            headers = {"Content-Length": "132"}
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        lfs_ptr = b"version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 123\n"
        with patch("urllib.request.urlopen", return_value=FakeResp(lfs_ptr)):
            with self.assertRaisesRegex(RuntimeError, "Git LFS pointer"):
                b.fetch_bytes("https://example.invalid/file.zip", max_bytes=1024, retries=1)

    def test_dynamic_thresholds_and_override(self):
        # Construct realistic synthetic baseline passing all static floors
        base_v4 = [ipaddress.IPv4Network(f"{11 + i // 256}.{i % 256}.0.0/16") for i in range(2300)]
        # 2300 * 65536 = 150,732,800 IPs; use 2500 for headroom
        base_v4 = [ipaddress.IPv4Network(f"{11 + i // 256}.{i % 256}.0.0/16") for i in range(2500)]
        base_v6 = [ipaddress.IPv6Network(f"2408:{i:x}::/32") for i in range(600)]

        # Small normal change (2% IPv4 IP change) passes
        small_v4 = base_v4[:-50]
        stats = b.validate_outputs(small_v4, base_v6, baseline=(base_v4, base_v6))
        self.assertAlmostEqual(stats["v4_ips_delta"], -0.02, places=4)

        # >5% IPv4 address drop blocked
        drop_v4 = base_v4[:-200]  # -8%
        with self.assertRaisesRegex(ValueError, "IPv4 address count"):
            b.validate_outputs(drop_v4, base_v6, baseline=(base_v4, base_v6))

        # >5% IPv4 address spike blocked
        spike_v4 = base_v4 + [ipaddress.IPv4Network(f"{30 + i // 256}.{i % 256}.0.0/16") for i in range(200)]
        with self.assertRaisesRegex(ValueError, "IPv4 address count"):
            b.validate_outputs(spike_v4, base_v6, baseline=(base_v4, base_v6))

        # >15% IPv6 coverage drop blocked even when CIDR count >= 500
        # Replace first 100 /32s with 100 /48s -> same 600 CIDR count, -16.7% address coverage!
        drop_v6_cov = [ipaddress.IPv6Network(f"2408:{i:x}::/48") for i in range(100)] + base_v6[100:]
        with self.assertRaisesRegex(ValueError, "IPv6 address coverage"):
            b.validate_outputs(base_v4, drop_v6_cov, baseline=(base_v4, base_v6))

        # Override allows approved large change
        override_stats = b.validate_outputs(
            drop_v4, drop_v6_cov, baseline=(base_v4, base_v6), allow_large_change=True
        )
        self.assertLess(override_stats["v4_ips_delta"], -0.05)

    def test_write_and_verify_dist(self):
        v4 = [ipaddress.IPv4Network("1.2.4.0/24")]
        v6 = [ipaddress.IPv6Network("240e::/20")]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            b.write_outputs(out, v4, v6)
            self.assertEqual(
                {p.name for p in out.iterdir()},
                {"cn-ip.txt", "surge-cn-ip.list", "surge-cn-ip-no-resolve.list"},
            )
            self.assertEqual((out / "cn-ip.txt").read_text(), "1.2.4.0/24\n240e::/20\n")

            plain = (out / "surge-cn-ip.list").read_text()
            self.assertIn("IPLocate.io", plain)
            self.assertIn("IP-CIDR,1.2.4.0/24\n", plain)
            self.assertIn("IP-CIDR6,240e::/20\n", plain)
            self.assertNotIn(",no-resolve", plain)

            no_res = (out / "surge-cn-ip-no-resolve.list").read_text()
            self.assertIn("IPLocate.io", no_res)
            self.assertIn("IP-CIDR,1.2.4.0/24,no-resolve\n", no_res)
            self.assertIn("IP-CIDR6,240e::/20,no-resolve\n", no_res)

            loaded_v4, loaded_v6 = b.load_baseline(out)
            self.assertEqual(loaded_v4, v4)
            self.assertEqual(loaded_v6, v6)

        # Verify actual committed dist/ if present in repo
        if (b.DIST / "cn-ip.txt").exists():
            b.verify_dist(b.DIST)


if __name__ == "__main__":
    unittest.main()
