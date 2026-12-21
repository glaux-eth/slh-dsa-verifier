#!/usr/bin/env python3
"""Check the standalone verifier against its upstream parity lock."""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VECTOR_DIR = ROOT / "test/vectors/acvp"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_equal(label, actual, expected):
    if type(actual) is not type(expected) or actual != expected:
        raise ValueError(f"{label}: expected {expected!r}, got {actual!r}")


def check_profiles(compiler):
    expected = dict(compiler)
    expected["solc"] = compiler["solc"].split("+", 1)[0]
    for filename in ("foundry.toml", "foundry.osaka.toml"):
        with (ROOT / filename).open("rb") as config:
            profile = tomllib.load(config)["profile"]["default"]
        for key, value in expected.items():
            check_equal(f"{filename}: {key}", profile.get(key), value)


def check_testnets(deployments):
    locked = [entry["chain_id"] for entry in deployments.values()]
    # Read the actual export so formatting and declaration order do not affect parity.
    script = (
        "import { TESTNET_CANDIDATE_CHAIN_IDS } from './packages/npm/src/index.mjs';"
        "console.log(JSON.stringify(TESTNET_CANDIDATE_CHAIN_IDS));"
    )
    exported = json.loads(subprocess.check_output(
        ["node", "--input-type=module", "--eval", script], cwd=ROOT, text=True
    ))
    for label, ids in (("parity lock", locked), ("npm", exported)):
        if not isinstance(ids, list) or not ids or any(type(i) is not int or i <= 0 for i in ids):
            raise ValueError(f"{label}: expected a list of positive integer chain IDs")
        if len(set(ids)) != len(ids):
            raise ValueError(f"{label}: duplicate testnet chain ID")
    check_equal("npm testnet chain IDs", sorted(exported), sorted(locked))
    print(f"Verified {len(locked)} testnet chain IDs against the npm export.")


def check_vectors(locked_hashes):
    manifest_path = VECTOR_DIR / "MANIFEST.json"
    check_equal("ACVP manifest SHA-256", sha256(manifest_path), locked_hashes[manifest_path.name])
    entries = read_json(manifest_path)["files"]
    expected = {entry["path"]: entry["sha256"].removeprefix("0x") for entry in entries}
    if len(expected) != len(entries):
        raise ValueError("ACVP manifest has duplicate vector paths")
    if expected.keys() & locked_hashes.keys():
        raise ValueError("ACVP manifest and parity lock overlap")
    expected.update(locked_hashes)

    files = {
        path.relative_to(VECTOR_DIR).as_posix(): path
        for path in VECTOR_DIR.rglob("*")
        if path.suffix in {".json", ".toml"} and path.is_file()
    }
    missing = expected.keys() - files.keys()
    unlisted = files.keys() - expected.keys()
    if missing or unlisted:
        raise ValueError(f"ACVP file set differs: missing {sorted(missing)}, unlisted {sorted(unlisted)}")
    for name, path in sorted(files.items()):
        check_equal(f"ACVP {name} SHA-256", sha256(path), expected[name])
    return len(files)


def keccak256(data):
    try:
        from eth_utils import keccak

        return "0x" + keccak(data).hex()
    except ImportError:
        pass

    try:
        from Crypto.Hash import keccak

        return "0x" + keccak.new(digest_bits=256, data=data).hexdigest()
    except ImportError:
        pass

    if shutil.which("cast"):
        return subprocess.check_output(["cast", "keccak", "0x" + data.hex()], text=True).strip()
    return None


def check_artifact(out, lock, require_keccak):
    artifact = read_json(out / "GlauxSlhVerifier.sol/GlauxSlhVerifier.json")
    hashes_checked = True
    for field, kind in (("deployedBytecode", "runtime"), ("bytecode", "initcode")):
        code = bytes.fromhex(artifact[field]["object"].removeprefix("0x"))
        check_equal(f"{kind} length", len(code), lock[f"{kind}_bytes"])
        digest = keccak256(code)
        if digest is None:
            hashes_checked = False
        else:
            check_equal(f"{kind} Keccak-256", digest, lock[f"{kind}_keccak"])
    print(f"Verified bytecode lengths in {out}.")
    if hashes_checked:
        print("Verified runtime and initcode Keccak-256 hashes.")
    elif require_keccak:
        raise ValueError("no Keccak-256 provider (cast, eth-utils or PyCryptodome); cannot verify bytecode hashes")
    else:
        print("Keccak-256 check unavailable. The Foundry parity test checks both hashes.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        help="require and check artifacts in this directory, including both Keccak-256 hashes",
    )
    args = parser.parse_args()

    try:
        lock = read_json(ROOT / "parity.lock.json")
        source = lock["source_path"]
        check_equal(f"{source} SHA-256", sha256(ROOT / source), lock["source_sha256"])
        interface = "src/ISlhDsaVerifier.sol"
        check_equal(f"{interface} SHA-256", sha256(ROOT / interface), lock["interface_sha256"])
        check_profiles(lock["compiler"])
        check_testnets(lock["testnet_deployments"])
        count = check_vectors(lock["acvp_file_sha256"])
        print(f"Verified verifier and interface SHA-256, compiler settings, and {count} ACVP file hashes.")

        out = args.out if args.out is not None else ROOT / "out"
        if args.out is not None or out.exists():
            # An explicit --out is a strict request: missing Keccak support fails instead of skipping.
            check_artifact(out, lock, require_keccak=args.out is not None)
        else:
            print("No out/ directory. Skipped artifact checks.")
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Parity check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
