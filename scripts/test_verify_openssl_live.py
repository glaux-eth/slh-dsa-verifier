#!/usr/bin/env python3
"""Tests for verify_openssl_live.py.

The offline tests replace the OpenSSL process. The integration tests need a real OpenSSL 3.5+ and are
skipped without one, unless OPENSSL is set: an explicitly chosen binary that is unsuitable is an error.
"""

import argparse
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
sys.path[:0] = [str(SCRIPTS), str(SCRIPTS / "fragments")]

import slh_fragments
import verify_openssl_live as live

ACVP = SCRIPTS.parent / "test/vectors/acvp"
PK = bytes(range(32))
VERSION = "OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.5.0 8 Apr 2025)\n"
LISTING = "  { 2.16.840.1.101.3.4.3.20, id-slh-dsa-sha2-128s, SLH-DSA-SHA2-128s } @ default\n"
PROVIDER_VERIFY_FAILURE = (
    "0011:error:030000EA:digital envelope routines:EVP_DigestVerify:"
    "provider signature failure:crypto/evp/m_sigver.c:785:SLH-DSA-SHA2-128s digest_verify\n"
)


def unhex(value):
    return bytes.fromhex(value.removeprefix("0x"))


def read_vectors(filename):
    return json.loads((ACVP / filename).read_text(encoding="utf-8"))["vectors"]


class FakeOpenssl:
    """Replaces subprocess.run. Accepts exactly the signatures that it issued."""

    def __init__(self, version=VERSION, listing=LISTING, signature_bytes=live.SIG_BYTES, verdict=None):
        self.version = version
        self.listing = listing
        self.signature_bytes = signature_bytes
        self.verdict = verdict
        self.issued = set()
        self.commands = []

    def __call__(self, command, **_):
        args = command[1:]
        self.commands.append(args)
        stdout, code = "", 0
        if args[0] == "version":
            stdout = self.version
        elif args[0] == "list":
            stdout = self.listing
        elif args[0] == "genpkey":
            self._path(args, "-out").write_text("fake key", encoding="utf-8")
        elif args[0] == "pkey":
            self._path(args, "-out").write_bytes(live.SPKI_PREFIX + PK)
        elif "-sign" in args:
            signed = self._signed(args)
            signature = (hashlib.sha256(repr(signed).encode()).digest() * 246)[: self.signature_bytes]
            self.issued.add((*signed, signature))
            self._path(args, "-out").write_bytes(signature)
        elif "-verify" in args:
            entry = (*self._signed(args), self._path(args, "-sigfile").read_bytes())
            valid = entry in self.issued if self.verdict is None else self.verdict
            stdout = "Signature Verified Successfully\n" if valid else "Signature Verification Failure\n"
            code = 0 if valid else 1
        else:
            raise AssertionError(f"unexpected command: {args}")
        return subprocess.CompletedProcess(command, code, stdout, "")

    @staticmethod
    def _path(args, option):
        return Path(args[args.index(option) + 1])

    def _signed(self, args):
        contexts = [arg.split(":", 1)[1] for arg in args if arg.startswith("hexcontext-string:")]
        return self._path(args, "-in").read_bytes(), "".join(contexts)


class OfflineTest(unittest.TestCase):
    def use(self, fake):
        patcher = mock.patch.object(live.subprocess, "run", fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        return fake

    def run_main(self, *argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(live, "find_openssl", return_value="openssl"),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = live.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_parses_openssl_versions(self):
        for text, expected in (
            (VERSION, (3, 5, 0)),
            ("OpenSSL 3.6.4 (Library: OpenSSL 3.6.4)", (3, 6, 4)),
            ("OpenSSL 3.10.12", (3, 10, 12)),
            ("OpenSSL 4.0.0-dev", (4, 0, 0)),
            ("OpenSSL 1.1.1w  11 Sep 2023", (1, 1, 1)),
        ):
            with self.subTest(text=text):
                self.assertEqual(live.parse_version(text), expected)

    def test_rejects_other_version_strings(self):
        for text in ("", "LibreSSL 3.3.6", "LibreSSL 4.2.0", "BoringSSL", "OpenSSL", "OpenSSL 3.5"):
            with self.subTest(text=text), self.assertRaises(live.OpensslError):
                live.parse_version(text)

    def test_matches_only_the_exact_algorithm(self):
        self.assertTrue(live.lists_algorithm(LISTING))
        for listing in (
            "",
            "{ SLH-DSA-SHA2-128f } @ default",
            "{ SLH-DSA-SHAKE-128s } @ default",
            "{ id-hash-slh-dsa-sha2-128s-with-sha256 } @ default",
        ):
            with self.subTest(listing=listing):
                self.assertFalse(live.lists_algorithm(listing))

    def test_check_support(self):
        self.use(FakeOpenssl())
        self.assertEqual(live.check_support("openssl"), VERSION.strip())

    def test_check_support_rejects_old_or_incomplete_builds(self):
        for fake, message in (
            (FakeOpenssl(version="OpenSSL 3.4.3 1 Jul 2025"), "3.5 or later"),
            (FakeOpenssl(version="OpenSSL 1.1.1w  11 Sep 2023"), "3.5 or later"),
            (FakeOpenssl(listing="{ ED25519 } @ default"), "does not list"),
        ):
            with (
                self.subTest(message=message),
                mock.patch.object(live.subprocess, "run", fake),
                self.assertRaisesRegex(live.OpensslError, message),
            ):
                live.check_support("openssl")

    def test_find_openssl_prefers_the_environment(self):
        with mock.patch.object(live.shutil, "which", side_effect=lambda name: f"found:{name}"):
            with mock.patch.dict(os.environ, {"OPENSSL": "/custom/openssl"}):
                self.assertEqual(live.find_openssl(), "found:/custom/openssl")
            with mock.patch.dict(os.environ, {"OPENSSL": ""}):
                self.assertEqual(live.find_openssl(), "found:openssl")

    def test_find_openssl_reports_a_missing_binary(self):
        with (
            mock.patch.object(live.shutil, "which", return_value=None),
            self.assertRaisesRegex(live.OpensslError, "not found"),
        ):
            live.find_openssl()

    def test_spki_prefix_matches_its_der_structure(self):
        arcs = (2, 16, 840, 1, 101, 3, 4, 3, 20)
        body = bytes([arcs[0] * 40 + arcs[1]])
        for arc in arcs[2:]:
            encoded = [arc & 0x7F]
            while arc := arc >> 7:
                encoded.insert(0, 0x80 | (arc & 0x7F))
            body += bytes(encoded)

        def tlv(tag, value):
            return bytes([tag, len(value)]) + value

        spki = tlv(0x30, tlv(0x30, tlv(0x06, body)) + tlv(0x03, b"\x00" + PK))
        self.assertEqual(spki, live.SPKI_PREFIX + PK)
        self.assertEqual(len(spki), 50)

    def test_extracts_the_public_key(self):
        self.assertEqual(live.extract_public_key(live.SPKI_PREFIX + PK), PK)

    def test_rejects_malformed_spki(self):
        valid = live.SPKI_PREFIX + PK
        for label, spki in (
            ("empty", b""),
            ("raw key", PK),
            ("31-byte key", valid[:-1]),
            ("33-byte key", valid + b"\x00"),
        ):
            with self.subTest(label), self.assertRaisesRegex(ValueError, "expected 50 bytes"):
                live.extract_public_key(spki)
        for index in range(len(live.SPKI_PREFIX)):
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "is not SLH-DSA"):
                live.extract_public_key(live.flip_bit(valid, index))

    def test_rejects_wrong_signature_lengths(self):
        for length in (0, 7855, 7857):
            fake = FakeOpenssl(signature_bytes=length)
            with (
                self.subTest(length=length),
                mock.patch.object(live.subprocess, "run", fake),
                self.assertRaisesRegex(ValueError, "expected 7856 bytes"),
            ):
                live.generate_fixture("openssl")

    def test_fixture_contents(self):
        fake = self.use(FakeOpenssl())
        fixture = live.generate_fixture("openssl")
        vectors = {vector["id"]: vector for vector in fixture["vectors"]}
        self.assertEqual(fixture["count"], 5)
        self.assertEqual(len(vectors), 5)
        self.assertEqual(
            [name for name, vector in vectors.items() if vector["expected"]],
            ["digest-empty-context", "message-with-context"],
        )
        for vector in vectors.values():
            self.assertEqual(unhex(vector["pk"]), PK)
            self.assertEqual(len(unhex(vector["signature"])), 7856)

        base = vectors["digest-empty-context"]
        self.assertEqual(base["context"], "0x")
        self.assertEqual(len(unhex(base["message"])), 32)
        for name, field in (("signature-bit-flip", "signature"), ("message-bit-flip", "message")):
            before = int.from_bytes(unhex(base[field]), "big")
            after = int.from_bytes(unhex(vectors[name][field]), "big")
            self.assertEqual((before ^ after).bit_count(), 1)
        self.assertEqual(vectors["wrong-context"]["signature"], base["signature"])
        self.assertNotEqual(vectors["wrong-context"]["context"], base["context"])

        signing = [args for args in fake.commands if "-sign" in args]
        self.assertEqual(len(signing), 2)
        for args in signing:
            self.assertIn("-rawin", args)
            self.assertNotIn("deterministic:1", args)

    def test_seed_selects_deterministic_key_and_signatures(self):
        fake = self.use(FakeOpenssl())
        seed = bytes(range(48))
        self.assertTrue(live.generate_fixture("openssl", seed)["deterministic"])
        keygen = next(args for args in fake.commands if args[0] == "genpkey")
        self.assertIn(f"hexseed:{seed.hex()}", keygen)
        for args in fake.commands:
            if "-sign" in args:
                self.assertIn("deterministic:1", args)

    def test_rejects_unexpected_openssl_verdicts(self):
        for verdict, case_id in ((True, "signature-bit-flip"), (False, "digest-empty-context")):
            fake = FakeOpenssl(verdict=verdict)
            with (
                self.subTest(verdict=verdict),
                mock.patch.object(live.subprocess, "run", fake),
                self.assertRaisesRegex(live.OpensslError, case_id),
            ):
                live.generate_fixture("openssl")

    def test_operational_failure_is_not_a_rejection(self):
        failure = "Signature Verification Failure\n"
        for code, stdout, stderr, detail in (
            (1, "", "cannot load key", "cannot load key"),
            (1, failure, "Error reading input file\n", "Error reading input file"),
            (1, failure, PROVIDER_VERIFY_FAILURE + "Error reading input file\n", "Error reading input file"),
            (-9, failure, "", "exit -9"),
        ):
            result = subprocess.CompletedProcess([], code, stdout, stderr)
            with (
                self.subTest(code=code, stderr=stderr),
                mock.patch.object(live, "run", return_value=result),
                tempfile.TemporaryDirectory() as name,
                self.assertRaisesRegex(live.OpensslError, detail),
            ):
                live.verify("openssl", Path(name), b"message", b"", bytes(live.SIG_BYTES))

    def test_signature_mismatch_with_provider_diagnostic_is_a_rejection(self):
        result = subprocess.CompletedProcess([], 1, "Signature Verification Failure\n", PROVIDER_VERIFY_FAILURE)
        with (
            mock.patch.object(live, "run", return_value=result),
            tempfile.TemporaryDirectory() as name,
        ):
            self.assertFalse(live.verify("openssl", Path(name), b"message", b"", bytes(live.SIG_BYTES)))

    def test_rejects_long_contexts(self):
        self.assertEqual(live.context_options(b""), [])
        self.assertEqual(len(live.context_options(bytes(255))), 2)
        with self.assertRaisesRegex(ValueError, "255"):
            live.context_options(bytes(256))

    def test_parse_seed(self):
        self.assertEqual(live.parse_seed("0x" + "ab" * 48), b"\xab" * 48)
        for text in ("", "ab" * 47, "ab" * 49, "zz" * 48):
            with self.subTest(text=text), self.assertRaises(argparse.ArgumentTypeError):
                live.parse_seed(text)

    def test_main_writes_the_fixture(self):
        self.use(FakeOpenssl())
        code, stdout, _ = self.run_main()
        self.assertEqual(code, 0)
        fixture = json.loads(stdout)
        self.assertEqual(fixture["format"], live.FORMAT)
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "nested/vectors.json"
            code, stdout, _ = self.run_main("--output", str(path))
            self.assertEqual((code, stdout), (0, ""))
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), fixture)

    def test_main_reports_unsupported_openssl(self):
        self.use(FakeOpenssl(version="OpenSSL 3.0.13 30 Jan 2024"))
        code, stdout, stderr = self.run_main()
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("OpenSSL 3.5 or later is required", stderr)


class IntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.binary = live.find_openssl()
            live.check_support(cls.binary)
        except (OSError, live.OpensslError, subprocess.SubprocessError) as error:
            if os.environ.get("OPENSSL"):
                raise
            raise unittest.SkipTest(f"needs OpenSSL 3.5+: {error}") from error

    def test_reproduces_acvp_public_keys(self):
        for vector in read_vectors("keygen-tg01.json"):
            seed = b"".join(unhex(vector[field]) for field in ("skSeed", "skPrf", "pkSeed"))
            with self.subTest(vector["id"]), tempfile.TemporaryDirectory() as name:
                self.assertEqual(live.generate_keypair(self.binary, Path(name), seed), unhex(vector["pk"]))

    def test_reproduces_acvp_deterministic_signatures(self):
        for vector in read_vectors("siggen-tg19.json"):
            message, context, expected = (unhex(vector[field]) for field in ("message", "context", "signature"))
            with self.subTest(vector["id"]), tempfile.TemporaryDirectory() as name:
                directory = Path(name)
                pk = live.generate_keypair(self.binary, directory, unhex(vector["sk"])[: live.SEED_BYTES])
                self.assertEqual(pk, unhex(vector["pk"]))
                signature = live.sign(self.binary, directory, message, context, deterministic=True)
                # Compare outside assertEqual to avoid printing two 7,856-byte values.
                self.assertTrue(signature == expected, "signature differs from the ACVP vector")
                self.assertTrue(live.verify(self.binary, directory, message, context, signature))

    def test_live_fixture_matches_the_python_verifier(self):
        fixture = live.generate_fixture(self.binary)
        self.assertEqual(fixture["count"], 5)
        for vector in fixture["vectors"]:
            fields = (unhex(vector[field]) for field in ("pk", "context", "message", "signature"))
            with self.subTest(vector["id"]):
                self.assertEqual(slh_fragments.slh_verify_pure(*fields), vector["expected"])

    def test_ephemeral_runs_use_new_keys(self):
        keys = set()
        for _ in range(2):
            with tempfile.TemporaryDirectory() as name:
                keys.add(live.generate_keypair(self.binary, Path(name)))
        self.assertEqual(len(keys), 2)


if __name__ == "__main__":
    unittest.main()
