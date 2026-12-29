import hashlib
import io
import ipaddress
import random
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import build as b


def make_zip(entries: dict[str, bytes], date_time: tuple[int, int, int, int, int, int] = (2026, 12, 25, 0, 0, 0)) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            info = zipfile.ZipInfo(name, date_time=date_time)
            zf.writestr(info, content)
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
        # Strict CIDR mode rejects host bits set
        with self.assertRaises(ValueError):
            b.parse_cidr_lines("1.2.3.4/24\n", 4)
        with self.assertRaises(ValueError):
            b.parse_mixed_cidr_lines("1.2.4.0/24\n240e::1/20\n")
        with self.assertRaises(ValueError):
            b.parse_iplocate_cn_csv(
                "network,continent_code,country_code,country_name\n1.2.3.4/24,AS,CN,China\n"
            )
        with self.assertRaises(ValueError):
            b.parse_iplocate_cn_csv("bad_col,other\n1.2.4.0/24,CN\n")
        with self.assertRaises(ValueError):
            b.parse_iplocate_cn_csv(
                "network,continent_code,country_code,country_name\n1.1.1.0/24,OC,AU,Australia\n"
            )

    def test_zip_validation_csv_content_hash_and_size_limits(self):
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
        expected_csv_sha = hashlib.sha256(valid_csv).hexdigest()

        zip_a = make_zip({"ip-to-country-20261224.csv": valid_csv}, date_time=(2026, 12, 24, 1, 0, 0))
        zip_b = make_zip({"ip-to-country-20261225.csv": valid_csv}, date_time=(2026, 12, 25, 9, 30, 0))
        self.assertNotEqual(zip_a, zip_b)

        v4_a, v6_a, name_a, sha_a = b.parse_iplocate_zip(zip_a, max_csv_bytes=1024)
        v4_b, v6_b, name_b, sha_b = b.parse_iplocate_zip(zip_b, max_csv_bytes=1024)
        self.assertEqual([str(n) for n in v4_a], ["1.2.4.0/24"])
        self.assertEqual([str(n) for n in v6_a], ["240e::/20"])
        self.assertEqual(name_a, "ip-to-country-20261224.csv")
        self.assertEqual(name_b, "ip-to-country-20261225.csv")
        # Identical decompressed CSV content produces identical SHA-256 regardless of ZIP timestamp/name
        self.assertEqual(sha_a, expected_csv_sha)
        self.assertEqual(sha_b, expected_csv_sha)

        # Enforces decompressed size ceiling
        with self.assertRaises(ValueError):
            b.parse_iplocate_zip(zip_b, max_csv_bytes=20)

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

    def test_dynamic_thresholds_churn_and_override(self):
        base_v4 = [ipaddress.IPv4Network(f"{11 + i // 256}.{i % 256}.0.0/16") for i in range(2500)]
        base_v6 = [ipaddress.IPv6Network(f"2408:{i:x}::/32") for i in range(600)]

        # Aggregation changes CIDR count without changing coverage.
        split_v4 = [part for net in base_v4 for part in net.subnets()]
        split_v6 = [part for net in base_v6 for part in net.subnets()]
        stats = b.validate_outputs(base_v4, base_v6, baseline=(split_v4, split_v6))
        self.assertEqual(stats["v4_cidrs_delta"], -0.5)
        self.assertEqual(stats["v4_churn"], 0)
        self.assertEqual(stats["v6_cidrs_delta"], -0.5)
        self.assertEqual(stats["v6_churn"], 0)

        # Small normal change (-2% IPv4 IP, 2% churn) passes
        small_v4 = base_v4[:-50]
        stats = b.validate_outputs(small_v4, base_v6, baseline=(base_v4, base_v6))
        self.assertAlmostEqual(stats["v4_ips_delta"], -0.02, places=4)
        self.assertAlmostEqual(stats["v4_churn"], 0.02, places=4)

        # Zero net delta, but 8% symmetric churn -> BLOCKED
        swapped_v4 = base_v4[100:] + [
            ipaddress.IPv4Network(f"{40 + i // 256}.{i % 256}.0.0/16") for i in range(100)
        ]
        with self.assertRaisesRegex(ValueError, "IPv4 address churn"):
            b.validate_outputs(swapped_v4, base_v6, baseline=(base_v4, base_v6))

        # Zero net IPv6 delta, but 20% symmetric churn -> BLOCKED
        swapped_v6 = base_v6[60:] + [
            ipaddress.IPv6Network(f"240e:{i:x}::/32") for i in range(60)
        ]
        with self.assertRaisesRegex(ValueError, "IPv6 address churn"):
            b.validate_outputs(base_v4, swapped_v6, baseline=(base_v4, base_v6))

        # >5% IPv4 address drop blocked
        drop_v4 = base_v4[:-200]
        with self.assertRaisesRegex(ValueError, "IPv4 address count"):
            b.validate_outputs(drop_v4, base_v6, baseline=(base_v4, base_v6))

        # >15% IPv6 coverage drop blocked even with identical CIDR count
        drop_v6_cov = [ipaddress.IPv6Network(f"2408:{i:x}::/48") for i in range(100)] + base_v6[100:]
        with self.assertRaisesRegex(ValueError, "IPv6 address coverage"):
            b.validate_outputs(base_v4, drop_v6_cov, baseline=(base_v4, base_v6))

        # Override allows approved large change / churn
        override_stats = b.validate_outputs(
            swapped_v4, swapped_v6, baseline=(base_v4, base_v6), allow_large_change=True
        )
        self.assertAlmostEqual(override_stats["v4_churn"], 0.08, places=4)
        self.assertAlmostEqual(override_stats["v6_churn"], 0.20, places=4)

    def test_every_input_triggers_rebuild(self):
        fp = dict.fromkeys(b.FINGERPRINT_KEYS, "old")
        self.assertEqual(len(fp), 4)
        for key in fp:
            changed = b.fingerprints_changed(fp, {**fp, key: "new"})
            self.assertEqual(changed, [key])
            self.assertFalse(b.should_skip_rebuild(changed, b.DIST, False))
        self.assertEqual(b.fingerprints_changed(fp, fp), [])

    def test_fingerprint_state_and_change_detection(self):
        fp1 = {
            "ip-to-country.csv": "aaa",
            "china.txt": "bbb",
            "china6.txt": "ccc",
            "scripts/build.py": "ddd",
        }
        self.assertEqual(b.fingerprints_changed(None, fp1), list(b.FINGERPRINT_KEYS))
        self.assertEqual(b.fingerprints_changed(fp1, dict(fp1)), [])

        fp2 = dict(fp1, **{"china6.txt": "eee"})
        self.assertEqual(b.fingerprints_changed(fp1, fp2), ["china6.txt"])

        fp3 = dict(fp1, **{"scripts/build.py": "fff"})
        self.assertEqual(b.fingerprints_changed(fp1, fp3), ["scripts/build.py"])

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state" / "upstream-sha256.json"
            self.assertIsNone(b.load_fingerprints(state_path))
            b.write_fingerprints(state_path, fp1, {})
            self.assertEqual(b.load_fingerprints(state_path), fp1)

            # Corrupted or non-object fingerprint JSON falls back to None (triggers rebuild)
            state_path.write_text("{not valid json", encoding="utf-8")
            self.assertIsNone(b.load_fingerprints(state_path))
            state_path.write_text("[1, 2, 3]\n", encoding="utf-8")
            self.assertIsNone(b.load_fingerprints(state_path))
            state_path.write_bytes(b"\xff\xfe")
            self.assertIsNone(b.load_fingerprints(state_path))

            # Custom --out without explicit --state isolates repo state/
            custom_out = Path(tmp) / "custom-out"
            self.assertIsNone(b.resolve_state_file(custom_out, None))
            self.assertEqual(b.resolve_state_file(custom_out, state_path), state_path)
            self.assertEqual(b.resolve_state_file(b.DIST, None), b.STATE_FILE)

    def test_skip_rebuild_verifies_output_completeness(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            out.mkdir()
            # Empty output dir must NOT skip rebuild even when fingerprints match
            self.assertFalse(b.should_skip_rebuild([], out, force=False))

            state = Path(tmp) / "state.json"
            v4 = [ipaddress.ip_network("1.2.4.0/24")]
            v6 = [ipaddress.ip_network("240e::/20")]
            hashes = b.write_outputs(out, v4, v6)
            b.write_fingerprints(state, dict.fromkeys(b.FINGERPRINT_KEYS, "test"), hashes)
            with patch.object(b, "validate_outputs"):
                self.assertTrue(b.should_skip_rebuild([], out, False, state))
                self.assertFalse(b.should_skip_rebuild([], out, True, state))
                for name in b.EXPECTED_OUTPUT_FILES:
                    path = out / name
                    data = path.read_bytes()
                    path.write_bytes(data.replace(b"\n", b"\r\n"))
                    with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                        b.verify_dist(out, state)
                    path.write_bytes(data)
                # All three formats agree with each other but not the approved build.
                b.write_outputs(out, v4 + [ipaddress.ip_network("9.9.9.9/32")], v6)
                self.assertFalse(b.should_skip_rebuild([], out, False, state))
                b.write_outputs(out, v4, v6)
                # Corrupted state JSON fails verify_dist strictly, but triggers rebuild in should_skip_rebuild
                state.write_text("{corrupt json", encoding="utf-8")
                with self.assertRaises(ValueError):
                    b.verify_dist(out, state)
                self.assertFalse(b.should_skip_rebuild([], out, False, state))
                b.write_fingerprints(state, dict.fromkeys(b.FINGERPRINT_KEYS, "test"), hashes)
                (out / "surge-cn-ip.list").unlink()
                self.assertFalse(b.should_skip_rebuild([], out, False, state))
                extra = out / "extra.txt"
                extra.touch()
                # Extra file must raise UnexpectedFilesError even if outputs were also tampered
                (out / "cn-ip.txt").write_text("tampered\n", encoding="utf-8")
                with self.assertRaises(b.UnexpectedFilesError):
                    b.verify_dist(out, state)
                with self.assertRaises(b.UnexpectedFilesError):
                    b.should_skip_rebuild([], out, False, state)
                self.assertTrue(extra.exists())

    def test_require_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = Path(tmp)
            self.assertIsNone(b.load_baseline(empty_dir, require_baseline=False))
            with self.assertRaisesRegex(ValueError, "Required baseline file missing"):
                b.load_baseline(empty_dir, require_baseline=True)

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

            loaded_v4, loaded_v6 = b.load_baseline(out, require_baseline=True)
            self.assertEqual(loaded_v4, v4)
            self.assertEqual(loaded_v6, v6)



if __name__ == "__main__":
    unittest.main()
