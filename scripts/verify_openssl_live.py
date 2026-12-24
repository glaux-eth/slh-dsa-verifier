#!/usr/bin/env python3
"""Generate fresh SLH-DSA-SHA2-128s vectors with a real OpenSSL 3.5+ binary.

Writes a JSON fixture that test/OpensslLive.t.sol checks against GlauxSlhVerifier. By default every run
uses a new key and hedged signatures. The private key stays in a temporary directory and is deleted.
Set OPENSSL to choose the binary, otherwise the first openssl on PATH is used.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FORMAT = "glaux.slh-openssl-live/1"
ALGORITHM = "SLH-DSA-SHA2-128s"
MIN_VERSION = (3, 5)
SEED_BYTES = 48
PK_BYTES = 32
SIG_BYTES = 7856
TIMEOUT_SECONDS = 300

# SEQUENCE (48) { SEQUENCE (11) { OID 2.16.840.1.101.3.4.3.20 }, BIT STRING (33, 0 unused bits) }
SPKI_PREFIX = bytes.fromhex("3030300b0609608648016503040314032100")

DIGEST = hashlib.sha256(FORMAT.encode("ascii")).digest()
MESSAGE = b"Live OpenSSL signature with a non-empty context"
CONTEXT = b"glaux.slh-openssl-live"


class OpensslError(Exception):
    """Raised when OpenSSL is missing, unsupported or returns an unexpected result."""


def run(binary, *args):
    return subprocess.run(
        [str(binary), *map(str, args)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=TIMEOUT_SECONDS,
        check=False,
    )


def run_checked(binary, *args):
    result = run(binary, *args)
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "no output"
        raise OpensslError(f"openssl {args[0]} exited with {result.returncode}: {detail}")
    return result.stdout


def find_openssl():
    requested = os.environ.get("OPENSSL") or "openssl"
    binary = shutil.which(requested)
    if binary is None:
        raise OpensslError(f"OpenSSL binary not found: {requested}")
    return binary


def parse_version(text):
    """Return (major, minor, patch). LibreSSL and other forks use their own version numbers."""
    match = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", text)
    if match is None:
        raise OpensslError(f"not an OpenSSL 3.5+ version string: {text.strip()!r}")
    return tuple(int(part) for part in match.groups())


def lists_algorithm(listing):
    return re.search(rf"(?<![\w-]){re.escape(ALGORITHM)}(?![\w-])", listing, re.IGNORECASE) is not None


def check_support(binary):
    """Return the version line of a binary that supports the parameter set."""
    version = run_checked(binary, "version").strip()
    if parse_version(version)[:2] < MIN_VERSION:
        raise OpensslError(f"OpenSSL 3.5 or later is required, found {version!r}")
    if not lists_algorithm(run_checked(binary, "list", "-signature-algorithms")):
        raise OpensslError(f"{version!r} does not list {ALGORITHM}")
    return version


def check_length(label, value, expected):
    if len(value) != expected:
        raise ValueError(f"{label}: expected {expected} bytes, got {len(value)}")
    return value


def extract_public_key(spki):
    """Extract PK.seed || PK.root from the only valid DER SubjectPublicKeyInfo encoding."""
    check_length("DER public key", spki, len(SPKI_PREFIX) + PK_BYTES)
    if not spki.startswith(SPKI_PREFIX):
        raise ValueError(f"DER public key is not {ALGORITHM}: prefix {spki[:len(SPKI_PREFIX)].hex()}")
    return spki[len(SPKI_PREFIX):]


def generate_keypair(binary, directory, seed=None):
    """Create key.pem and pub.der in directory. The seed is SK.seed || SK.prf || PK.seed."""
    options = []
    if seed is not None:
        options = ["-pkeyopt", f"hexseed:{check_length('seed', seed, SEED_BYTES).hex()}"]
    key, public = directory / "key.pem", directory / "pub.der"
    run_checked(binary, "genpkey", "-algorithm", ALGORITHM, *options, "-out", key)
    run_checked(binary, "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public)
    return extract_public_key(public.read_bytes())


def context_options(context):
    if len(context) > 255:
        raise ValueError("context longer than 255 bytes")
    return ["-pkeyopt", f"hexcontext-string:{context.hex()}"] if context else []


def sign(binary, directory, message, context=b"", deterministic=False):
    """Sign the raw message with Pure SLH-DSA (FIPS 205 Algorithm 22), without an external prehash."""
    message_path, signature_path = directory / "message.bin", directory / "signature.bin"
    message_path.write_bytes(message)
    signature_path.unlink(missing_ok=True)
    options = context_options(context)
    if deterministic:
        options += ["-pkeyopt", "deterministic:1"]
    run_checked(
        binary, "pkeyutl", "-sign", "-rawin", "-inkey", directory / "key.pem",
        "-in", message_path, "-out", signature_path, *options,
    )
    return check_length("signature", signature_path.read_bytes(), SIG_BYTES)


def verify(binary, directory, message, context, signature):
    """Return OpenSSL's verdict. Operational failures raise instead of counting as a rejection."""
    message_path, signature_path = directory / "message.bin", directory / "signature.bin"
    message_path.write_bytes(message)
    signature_path.write_bytes(signature)
    result = run(
        binary, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", directory / "pub.der",
        "-in", message_path, "-sigfile", signature_path, *context_options(context),
    )
    verdict = result.stdout.strip()
    if result.returncode == 0 and verdict == "Signature Verified Successfully":
        return True
    stderr = result.stderr.strip()
    if result.returncode == 1 and verdict == "Signature Verification Failure":
        # pkeyutl prints the same verdict for verification and raw input read failures.
        # A plain mismatch can leave one generic EVP_DigestVerify error on stderr.
        mismatch = ":digital envelope routines:EVP_DigestVerify:provider signature failure:"
        if not stderr or (mismatch in stderr and "\n" not in stderr):
            return False
    detail = stderr or verdict or "no output"
    raise OpensslError(f"openssl pkeyutl gave no verdict (exit {result.returncode}): {detail}")


def flip_bit(data, index):
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


def to_hex(data):
    return "0x" + data.hex()


def generate_fixture(binary, seed=None):
    """Sign, build the negative cases and require OpenSSL to agree with every expected verdict."""
    version = check_support(binary)
    deterministic = seed is not None
    with tempfile.TemporaryDirectory(prefix="openssl-live-") as name:
        directory = Path(name)
        pk = generate_keypair(binary, directory, seed)
        digest_sig = sign(binary, directory, DIGEST, deterministic=deterministic)
        context_sig = sign(binary, directory, MESSAGE, CONTEXT, deterministic)
        cases = (
            ("digest-empty-context", b"", DIGEST, digest_sig, True),
            ("message-with-context", CONTEXT, MESSAGE, context_sig, True),
            ("signature-bit-flip", b"", DIGEST, flip_bit(digest_sig, -1), False),
            ("message-bit-flip", b"", flip_bit(DIGEST, 0), digest_sig, False),
            ("wrong-context", CONTEXT, DIGEST, digest_sig, False),
        )
        vectors = []
        for case_id, context, message, signature, expected in cases:
            verdict = verify(binary, directory, message, context, signature)
            if verdict != expected:
                raise OpensslError(f"{case_id}: expected OpenSSL verdict {expected}, got {verdict}")
            vectors.append({
                "id": case_id,
                "pk": to_hex(pk),
                "context": to_hex(context),
                "message": to_hex(message),
                "signature": to_hex(signature),
                "expected": expected,
            })
    return {
        "format": FORMAT,
        "parameterSet": ALGORITHM,
        "opensslVersion": version,
        "deterministic": deterministic,
        "count": len(vectors),
        "vectors": vectors,
    }


def parse_seed(text):
    try:
        return check_length("seed", bytes.fromhex(text.removeprefix("0x")), SEED_BYTES)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--output", type=Path, metavar="PATH", help="write the JSON fixture here instead of stdout")
    parser.add_argument(
        "--seed",
        type=parse_seed,
        metavar="HEX",
        help="TEST ONLY: 48-byte key seed (SK.seed || SK.prf || PK.seed), also selects deterministic signing",
    )
    args = parser.parse_args(argv)

    try:
        fixture = generate_fixture(find_openssl(), args.seed)
        text = json.dumps(fixture, indent=2) + "\n"
        if args.output is None:
            sys.stdout.write(text)
        else:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
    except (OSError, ValueError, OpensslError, subprocess.SubprocessError) as error:
        print(f"OpenSSL live check failed: {error}", file=sys.stderr)
        return 1
    accepted = sum(vector["expected"] for vector in fixture["vectors"])
    print(
        f"{fixture['opensslVersion']}: {fixture['count']} vectors match OpenSSL's verdicts, {accepted} accepted.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
