import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export const packageRoot = new URL("../", import.meta.url);
const repoRoot = new URL("../../", packageRoot);

const ROUND_CONSTANTS = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const ROTATIONS = [
  0n, 1n, 62n, 28n, 27n,
  36n, 44n, 6n, 55n, 20n,
  3n, 10n, 43n, 25n, 39n,
  41n, 45n, 15n, 21n, 8n,
  18n, 2n, 61n, 56n, 14n,
];
const LANE_MASK = (1n << 64n) - 1n;
const RATE_BYTES = 136;

function rotateLeft(lane, shift) {
  return ((lane << shift) | (lane >> (64n - shift))) & LANE_MASK;
}

function permute(state) {
  const columns = Array(5);
  const moved = Array(25);
  for (const constant of ROUND_CONSTANTS) {
    // Theta uses the parity of each column and its two neighbors.
    for (let x = 0; x < 5; x++) {
      columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const delta = columns[(x + 4) % 5] ^ rotateLeft(columns[(x + 1) % 5], 1n);
      for (let y = 0; y < 5; y++) {
        const lane = x + 5 * y;
        // Rho rotates each lane and Pi moves it to its new coordinates.
        moved[y + 5 * ((2 * x + 3 * y) % 5)] = rotateLeft(state[lane] ^ delta, ROTATIONS[lane]);
      }
    }
    // Chi combines neighboring lanes and Iota XORs the round constant.
    for (let y = 0; y < 5; y++) {
      const row = 5 * y;
      for (let x = 0; x < 5; x++) {
        state[row + x] = moved[row + x] ^ (~moved[row + (x + 1) % 5] & moved[row + (x + 2) % 5]);
      }
    }
    state[0] ^= constant;
  }
}

export function keccak256(data) {
  const padded = Buffer.alloc((Math.floor(data.length / RATE_BYTES) + 1) * RATE_BYTES);
  padded.set(data);
  padded[data.length] = 0x01; // Ethereum Keccak uses the original Keccak suffix.
  padded[padded.length - 1] |= 0x80;
  const state = Array(25).fill(0n);
  for (let block = 0; block < padded.length; block += RATE_BYTES) {
    for (let offset = 0; offset < RATE_BYTES; offset += 8) {
      state[offset / 8] ^= padded.readBigUInt64LE(block + offset);
    }
    permute(state);
  }
  const digest = Buffer.alloc(32);
  for (let lane = 0; lane < 4; lane++) {
    digest.writeBigUInt64LE(state[lane], lane * 8);
  }
  return `0x${digest.toString("hex")}`;
}

export function readJson(url) {
  return JSON.parse(readFileSync(url, "utf8"));
}

export function readParityLock() {
  const lock = readJson(new URL("parity.lock.json", repoRoot));
  assert.equal(lock.source_path, "src/GlauxSlhVerifier.sol", "Locked verifier source path");
  for (const [file, hash] of [
    [lock.source_path, lock.source_sha256],
    ["src/ISlhDsaVerifier.sol", lock.interface_sha256],
  ]) {
    const bytes = readFileSync(new URL(file, repoRoot));
    assert.equal(createHash("sha256").update(bytes).digest("hex"), hash, `${file} SHA-256`);
  }
  return lock;
}

export function readFoundryArtifact() {
  return readJson(new URL("out/GlauxSlhVerifier.sol/GlauxSlhVerifier.json", repoRoot));
}

export function verifyBytecode(bytecode, kind, lock) {
  assert.ok(bytecode.startsWith("0x"), `${kind} bytecode must have a 0x prefix`);
  const hex = bytecode.slice(2);
  assert.ok(hex.length > 0 && hex.length % 2 === 0 && !/[^0-9a-f]/.test(hex),
    `${kind} must be lowercase hex bytecode`);
  const bytes = Buffer.from(hex, "hex");
  assert.equal(bytes.length, lock[`${kind}_bytes`], `${kind} bytecode size`);
  assert.equal(keccak256(bytes), lock[`${kind}_keccak`], `${kind} bytecode Keccak-256`);
}
