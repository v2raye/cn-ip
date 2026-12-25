import ipaddress
import tempfile
import unittest
from pathlib import Path

import build as b


class BuildTests(unittest.TestCase):
    def test_exact_intersection_and_reserved_exclusion(self):
        iplocate_v4 = [
            ipaddress.IPv4Network("1.0.0.0/24"),      # Cloudflare (not in operator)
            ipaddress.IPv4Network("1.2.0.0/22"),      # Partially overlaps operator
            ipaddress.IPv4Network("10.0.0.0/8"),      # Private (must be stripped)
        ]
        operator_v4 = [
            ipaddress.IPv4Network("1.2.1.0/24"),
            ipaddress.IPv4Network("1.2.2.0/24"),
            ipaddress.IPv4Network("10.0.0.0/16"),     # Private (must be stripped)
            ipaddress.IPv4Network("2.2.2.0/24"),      # Not in IPLocate CN
        ]
        iplocate_v6 = [
            ipaddress.IPv6Network("2408:8000::/20"),
            ipaddress.IPv6Network("fc00::/7"),
        ]
        operator_v6 = [
            ipaddress.IPv6Network("2408:8000::/21"),
            ipaddress.IPv6Network("2408:8800::/21"),
            ipaddress.IPv6Network("fc00::/16"),
        ]

        v4, v6 = b.compute_intersection(iplocate_v4, iplocate_v6, operator_v4, operator_v6)
        self.assertEqual([str(n) for n in v4], ["1.2.1.0/24", "1.2.2.0/24"])
        self.assertEqual([str(n) for n in v6], ["2408:8000::/20"])

    def test_parse_iplocate_cn_csv(self):
        csv_text = (
            "network,continent_code,country_code,country_name\n"
            "1.2.4.0/24,AS,CN,China\n"
            "1.1.1.0/24,OC,AU,Australia\n"
            "240e::/20,AS,CN,China\n"
            "2001:4860::/32,NA,US,United States\n"
        )
        v4, v6 = b.parse_iplocate_cn_csv(csv_text)
        self.assertEqual([str(n) for n in v4], ["1.2.4.0/24"])
        self.assertEqual([str(n) for n in v6], ["240e::/20"])

    def test_write_outputs(self):
        v4 = [ipaddress.IPv4Network("1.2.4.0/24")]
        v6 = [ipaddress.IPv6Network("240e::/20")]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            b.write_outputs(out, v4, v6)
            self.assertEqual((out / "cn-ipv4.txt").read_text(), "1.2.4.0/24\n")
            self.assertEqual((out / "cn-ipv6.txt").read_text(), "240e::/20\n")
            self.assertEqual((out / "cn-ip.txt").read_text(), "1.2.4.0/24\n240e::/20\n")
            surge_all = (out / "surge-cn-ip.list").read_text()
            self.assertIn("IP-CIDR,1.2.4.0/24,no-resolve", surge_all)
            self.assertIn("IP-CIDR6,240e::/20,no-resolve", surge_all)
            self.assertIn("IPLocate.io", surge_all)


if __name__ == "__main__":
    unittest.main()
