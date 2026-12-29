from copy import deepcopy
import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

UTILS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(UTILS))
import generate_app_configs as generator
import scan_electrums
from electrum_pins import (is_valid_pin_value, spki_sha256_of_der_cert,
                           validate_pins)

COIN = "PINTEST"
PIN_A = "AB:CD:" + "ef" * 30
PIN_A_NORMALIZED = "abcd" + "ef" * 30
PIN_B = "12" * 32
CONTACT = [{"email": "ops@example.com"}]


def pinned_entry(pin=PIN_A):
    return {
        "url": "a.example.com:50002",
        "protocol": "SSL",
        "ws_url": "a.example.com:50004",
        "spki_sha256": pin,
        "contact": CONTACT,
    }


UNPINNED_SSL = {
    "url": "d.example.com:50002",
    "protocol": "SSL",
    "ws_url": "d.example.com:50004",
    "contact": CONTACT,
    "disable_cert_verification": True,
}
UNPINNED_TCP = {"url": "c.example.com:50001", "contact": CONTACT}


def scan_report(tcp=(), ssl=(), wss=()):
    now = int(time.time())
    return {COIN: {
        "tcp": {url: {"last_connection": now} for url in tcp},
        "ssl": {url: {"last_connection": now} for url in ssl},
        "wss": {url: {"last_connection": now} for url in wss},
    }}


def full_report():
    # The TCP row for the pinned url stands for a scan that also reached it
    # over TCP (for example from a second entry with the same url).
    return scan_report(
        tcp=["a.example.com:50002", "c.example.com:50001"],
        ssl=["a.example.com:50002", "d.example.com:50002"],
        wss=["a.example.com:50004", "d.example.com:50004"],
    )


def generate(electrums, report):
    """Run CoinConfig.get_electrums on a temporary electrums/<COIN> file."""
    with tempfile.TemporaryDirectory() as directory:
        os.mkdir(os.path.join(directory, "electrums"))
        with open(os.path.join(directory, "electrums", COIN), "w") as handle:
            json.dump(electrums, handle)
        with patch.object(generator, "repo_path", directory), patch.object(
                generator, "electrum_coins", [COIN]):
            config = generator.CoinConfig(
                {"coin": COIN, "protocol": {"type": "UTXO"}, "sign_message_prefix": ""}, report)
            config.get_electrums()
            return config.data[COIN]


def by_protocol(electrums, url_prefix):
    return {e["protocol"]: e for e in electrums if e["url"].startswith(url_prefix)}


class GeneratorPinTests(unittest.TestCase):
    def test_pin_stays_on_ssl_and_leaves_tcp_and_wss_copies(self):
        data = generate([pinned_entry(), UNPINNED_TCP, UNPINNED_SSL], full_report())
        copies = by_protocol(data["electrum"], "a.example.com")
        self.assertEqual(set(copies), {"SSL", "TCP", "WSS"})
        self.assertEqual(copies["SSL"]["spki_sha256"], PIN_A_NORMALIZED)
        self.assertNotIn("spki_sha256", copies["TCP"])
        self.assertNotIn("spki_sha256", copies["WSS"])
        self.assertEqual(copies["WSS"]["url"], "a.example.com:50004")
        # The other keys of the source entry are still carried.
        for entry in copies.values():
            self.assertEqual(entry["contact"], CONTACT)

    def test_string_and_list_values(self):
        cases = [
            (PIN_A, PIN_A_NORMALIZED),
            ([PIN_A, PIN_B], [PIN_A_NORMALIZED, PIN_B]),
            ([PIN_B], [PIN_B]),
        ]
        for value, expected in cases:
            with self.subTest(value=value):
                data = generate([pinned_entry(value)], full_report())
                copies = by_protocol(data["electrum"], "a.example.com")
                self.assertEqual(copies["SSL"]["spki_sha256"], expected)
                self.assertNotIn("spki_sha256", copies["TCP"])
                self.assertNotIn("spki_sha256", copies["WSS"])

    def test_malformed_value_fails_generation_without_echoing_it(self):
        bad_values = [
            "ab" * 31,                 # too short
            "ab" * 33,                 # too long
            "zz" * 32,                 # not hex
            " " + PIN_B,               # whitespace is not ignored
            "",
            [],
            [PIN_B] * 5,               # more than four
            [PIN_B, "ab" * 31],
            [PIN_B, 7],
            7,
            None,
            True,
            {"sha256": PIN_B},
        ]
        for value in bad_values:
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as caught:
                    generate([pinned_entry(value)], full_report())
                message = str(caught.exception)
                self.assertIn(f"electrums/{COIN}", message)
                self.assertIn("a.example.com:50002", message)
                if isinstance(value, str) and value.strip():
                    self.assertNotIn(value.strip(), message)

    def test_pin_without_ssl_endpoint_fails_generation(self):
        for entry in [
            {"url": "b.example.com:50001", "spki_sha256": PIN_B},
            {"url": "b.example.com:50001", "protocol": "TCP", "spki_sha256": PIN_B},
            {"url": "b.example.com:50001", "ws_url": "b.example.com:50004", "spki_sha256": PIN_B},
        ]:
            with self.subTest(entry=entry):
                with self.assertRaisesRegex(ValueError, "b.example.com:50001.*SSL"):
                    generate([entry], scan_report(tcp=["b.example.com:50001"]))

    def test_entries_without_pin_are_unchanged_byte_for_byte(self):
        source = [UNPINNED_TCP, UNPINNED_SSL]
        new = generate(deepcopy(source), full_report())
        # The same run with the pin handling switched off is the old behavior.
        with patch.object(generator, "apply_pin_rule", lambda entry: entry), patch.object(
                generator, "validate_pins", lambda coin, electrums: None):
            old = generate(deepcopy(source), full_report())
        self.assertEqual(json.dumps(new, indent=4), json.dumps(old, indent=4))
        expected = sorted([
            {"url": "c.example.com:50001", "contact": CONTACT, "protocol": "TCP"},
            {"url": "d.example.com:50002", "protocol": "SSL", "contact": CONTACT,
             "disable_cert_verification": True},
            {"url": "d.example.com:50004", "protocol": "WSS", "contact": CONTACT,
             "disable_cert_verification": True},
        ], key=lambda e: e["url"])
        self.assertEqual(json.dumps(new["electrum"], indent=4), json.dumps(expected, indent=4))

    def test_filtered_files_keep_pin_on_ssl_only(self):
        data = generate([pinned_entry(), UNPINNED_TCP, UNPINNED_SSL], full_report())
        catalog = {COIN: data}
        with tempfile.TemporaryDirectory() as directory, patch.object(generator, "script_path", directory):
            ssl = generator.filter_ssl(deepcopy(catalog))
            tcp = generator.filter_tcp(deepcopy(catalog), ssl)
            wss = generator.filter_wss(deepcopy(catalog))
        for name, filtered in (("ssl", ssl), ("tcp", tcp), ("wss", wss)):
            with self.subTest(file=name):
                self.assertIn(COIN, filtered)
                for entry in filtered[COIN]["electrum"]:
                    if entry["protocol"] == "SSL" and entry["url"].startswith("a.example.com"):
                        self.assertEqual(entry["spki_sha256"], PIN_A_NORMALIZED)
                    else:
                        self.assertNotIn("spki_sha256", entry)
        self.assertTrue(any("spki_sha256" in e for e in ssl[COIN]["electrum"]))
        self.assertTrue(any("spki_sha256" in e for e in tcp[COIN]["electrum"]))


class ScanPinTests(unittest.TestCase):
    def test_validator(self):
        self.assertTrue(is_valid_pin_value(PIN_A))
        self.assertTrue(is_valid_pin_value(PIN_A.upper()))
        self.assertTrue(is_valid_pin_value([PIN_A, PIN_B, PIN_B, PIN_B]))
        self.assertFalse(is_valid_pin_value([PIN_A] * 5))
        validate_pins(COIN, [UNPINNED_TCP, UNPINNED_SSL, pinned_entry()])

    def test_scan_refuses_bad_pin_before_scanning(self):
        with tempfile.TemporaryDirectory() as directory:
            os.mkdir(os.path.join(directory, "electrums"))
            with open(os.path.join(directory, "electrums", COIN), "w") as handle:
                json.dump([pinned_entry("ab" * 31)], handle)
            with patch.object(scan_electrums, "repo_path", directory), patch("builtins.print"):
                with self.assertRaises(SystemExit):
                    scan_electrums.get_repo_electrums()

    def test_spki_hash_of_certificate(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a.example.com")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                .sign(key, hashes.SHA256()))
        spki = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(
            spki_sha256_of_der_cert(cert.public_bytes(serialization.Encoding.DER)),
            hashlib.sha256(spki).hexdigest())


if __name__ == "__main__":
    unittest.main()
