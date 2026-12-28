import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import * as pkg from "@glaux-eth/slh-dsa-verifier";
import * as calldata from "@glaux-eth/slh-dsa-verifier/calldata";
import { keccak256, packageRoot, readJson, readParityLock, verifyBytecode } from "./parity.mjs";

const manifest = readJson(new URL("package.json", packageRoot));
const lock = readParityLock();

assert.equal(manifest.name, "@glaux-eth/slh-dsa-verifier");
assert.equal(manifest.version, "0.2.0");
assert.equal(manifest.license, "MIT");
const rootLicense = readFileSync(new URL("../../LICENSE", packageRoot), "utf8");
assert.ok(rootLicense.startsWith("MIT License"), "Root LICENSE must start with MIT License");
assert.equal(manifest.scripts?.prepublishOnly, "node scripts/check-package.mjs && node --test test/calldata.test.mjs");
assert.equal(manifest.scripts?.prepack, "node scripts/license.mjs stage");
assert.equal(manifest.scripts?.postpack, "node scripts/license.mjs clean");
assert.equal(manifest.type, "module");
assert.equal(manifest.types, "./src/index.d.ts");
assert.equal(manifest.sideEffects, false);
assert.deepEqual(manifest.dependencies, {});
for (const field of ["optionalDependencies", "peerDependencies"]) {
  assert.deepEqual(manifest[field] ?? {}, {}, field);
}
assert.deepEqual(manifest.bundleDependencies ?? [], []);
assert.deepEqual(manifest.bundledDependencies ?? [], []);
assert.deepEqual(manifest.exports, {
  ".": { types: "./src/index.d.ts", import: "./src/index.mjs", default: "./src/index.mjs" },
  "./calldata": { types: "./src/calldata.d.ts", import: "./src/calldata.mjs", default: "./src/calldata.mjs" },
});
for (const conditions of Object.values(manifest.exports)) {
  assert.deepEqual(Object.keys(conditions), ["types", "import", "default"]);
}

const calldataExports = [
  "ERC7913_INVALID_VALUE",
  "ERC7913_MAGIC_VALUE",
  "ERC7913_SLH_VERIFIER_ABI",
  "ERC7913_VERIFY_SELECTOR",
  "GLAUX_SLH_VERIFIER_SELECTOR",
  "SLH_DSA_SHA2_128S_PARAMS",
  "decodeErc7913VerifyReturn",
  "decodeVerifyPureReturn",
  "encodeErc7913Signer",
  "encodeErc7913VerifyCalldata",
  "encodeVerifyMessage32Calldata",
  "encodeVerifyPureCalldata",
];
assert.deepEqual(Object.keys(calldata), calldataExports);
for (const name of calldataExports) {
  assert.equal(pkg[name], calldata[name], `Root re-export of ${name}`);
}
assert.deepEqual(Object.keys(pkg), [
  "CANONICAL_CANDIDATE_ADDRESS",
  "GLAUX_SLH_VERIFIER_ABI",
  "GLAUX_SLH_VERIFIER_CREATION_BYTECODE",
  "GLAUX_SLH_VERIFIER_CREATION_CODEHASH",
  "GLAUX_SLH_VERIFIER_CREATION_SIZE",
  "GLAUX_SLH_VERIFIER_RUNTIME_BYTECODE",
  "GLAUX_SLH_VERIFIER_RUNTIME_CODEHASH",
  "GLAUX_SLH_VERIFIER_RUNTIME_SIZE",
  "TESTNET_CANDIDATE_CHAIN_IDS",
  ...calldataExports,
].sort());

const [verify, error] = pkg.GLAUX_SLH_VERIFIER_ABI;
assert.equal(pkg.GLAUX_SLH_VERIFIER_ABI.length, 2);
assert.deepEqual(verify, {
  type: "function",
  name: "verifyPure",
  inputs: ["pk", "ctx", "m", "sig"].map((name) => ({ name, type: "bytes", internalType: "bytes" })),
  outputs: [{ name: "", type: "bool", internalType: "bool" }],
  stateMutability: "view",
});
assert.deepEqual(error, { type: "error", name: "Sha256PrecompileFailed", inputs: [] });
const signature = `${verify.name}(${verify.inputs.map(({ type }) => type).join(",")})`;
assert.equal(keccak256(Buffer.from(signature)).slice(0, 10), pkg.GLAUX_SLH_VERIFIER_SELECTOR);
assert.equal(pkg.GLAUX_SLH_VERIFIER_SELECTOR, "0x3187b2d4");
assert.deepEqual(pkg.SLH_DSA_SHA2_128S_PARAMS, { pkBytes: 32, sigBytes: 7856, maxContextBytes: 255 });

const functionSelector = ({ name, inputs }) =>
  keccak256(Buffer.from(`${name}(${inputs.map(({ type }) => type).join(",")})`)).slice(0, 10);
assert.equal(pkg.ERC7913_SLH_VERIFIER_ABI.length, 2);
const [erc7913Verify, supportsInterface] = pkg.ERC7913_SLH_VERIFIER_ABI;
assert.equal(functionSelector(erc7913Verify), pkg.ERC7913_VERIFY_SELECTOR);
assert.equal(functionSelector(supportsInterface), "0x01ffc9a7");
assert.equal(pkg.ERC7913_VERIFY_SELECTOR, "0x024ad318");
assert.equal(pkg.ERC7913_MAGIC_VALUE, pkg.ERC7913_VERIFY_SELECTOR);
assert.equal(pkg.ERC7913_INVALID_VALUE, "0xffffffff");

assert.equal(pkg.GLAUX_SLH_VERIFIER_RUNTIME_CODEHASH, lock.runtime_keccak);
assert.equal(pkg.GLAUX_SLH_VERIFIER_CREATION_CODEHASH, lock.initcode_keccak);
assert.equal(pkg.GLAUX_SLH_VERIFIER_RUNTIME_SIZE, lock.runtime_bytes);
assert.equal(pkg.GLAUX_SLH_VERIFIER_CREATION_SIZE, lock.initcode_bytes);
verifyBytecode(pkg.GLAUX_SLH_VERIFIER_RUNTIME_BYTECODE, "runtime", lock);
verifyBytecode(pkg.GLAUX_SLH_VERIFIER_CREATION_BYTECODE, "initcode", lock);
assert.equal(pkg.CANONICAL_CANDIDATE_ADDRESS, "0x8E54Ce06A80620061bf0c54251F5F888b800CAf9");
const lockedDeployments = Object.values(lock.testnet_deployments);
const expectedChainIds = lockedDeployments.map(({ chain_id }) => chain_id);
assert.ok(expectedChainIds.length > 0, "Missing testnet deployments");
assert.ok(Array.isArray(pkg.TESTNET_CANDIDATE_CHAIN_IDS), "Expected an array of testnet chain IDs");
assert.ok(expectedChainIds.every((id) => Number.isSafeInteger(id) && id > 0), "Invalid locked chain ID");
assert.equal(new Set(expectedChainIds).size, expectedChainIds.length, "Duplicate locked chain ID");
const byChainId = (a, b) => a - b;
assert.deepEqual(
  [...pkg.TESTNET_CANDIDATE_CHAIN_IDS].sort(byChainId),
  expectedChainIds.sort(byChainId),
  "Testnet candidate chain IDs must match the parity lock exactly",
);
for (const { address, canonical } of lockedDeployments) {
  assert.equal(address, pkg.CANONICAL_CANDIDATE_ADDRESS);
  assert.equal(canonical, false);
}

const declarations = readFileSync(new URL("src/index.d.ts", packageRoot), "utf8")
  .replace(/\/\*[\s\S]*?\*\/|\/\/[^\r\n]*/g, " ");
const lockedLiteralTypes = {
  GLAUX_SLH_VERIFIER_RUNTIME_CODEHASH: JSON.stringify(lock.runtime_keccak),
  GLAUX_SLH_VERIFIER_CREATION_CODEHASH: JSON.stringify(lock.initcode_keccak),
  GLAUX_SLH_VERIFIER_RUNTIME_SIZE: String(lock.runtime_bytes),
  GLAUX_SLH_VERIFIER_CREATION_SIZE: String(lock.initcode_bytes),
  CANONICAL_CANDIDATE_ADDRESS: JSON.stringify(lockedDeployments[0].address),
  // The lock pins membership and the runtime export also fixes tuple order.
  TESTNET_CANDIDATE_CHAIN_IDS: `readonly [${pkg.TESTNET_CANDIDATE_CHAIN_IDS.join(", ")}]`,
};
const literalTokens = (type) => type.match(/"[^"\r\n]*"|\w+|\S/g);
for (const [name, expected] of Object.entries(lockedLiteralTypes)) {
  const pattern = new RegExp(`^[ \\t]*export\\s+declare\\s+const\\s+${name}\\s*:\\s*([^;]+);`, "gm");
  const matches = [...declarations.matchAll(pattern)];
  assert.equal(matches.length, 1, `src/index.d.ts must declare ${name} exactly once`);
  assert.deepEqual(literalTokens(matches[0][1]), literalTokens(expected),
    `src/index.d.ts ${name} must match the locked literal type ${expected}`);
}

const expectedPaths = {
  "": ["README.md", "package.json", "scripts/", "src/", "test/"],
  "scripts/": ["check-package.mjs", "generate-artifact.mjs", "license.mjs", "parity.mjs"],
  "src/": [
    "artifact.generated.d.ts",
    "artifact.generated.mjs",
    "calldata.d.ts",
    "calldata.mjs",
    "index.d.ts",
    "index.mjs",
  ],
  "test/": ["calldata.test.mjs"],
};
for (const [directory, expected] of Object.entries(expectedPaths)) {
  const entries = readdirSync(new URL(directory || "./", packageRoot), { withFileTypes: true });
  const actual = entries.map((entry) => {
    assert.ok(entry.isFile() || entry.isDirectory(), `Unexpected entry ${directory}${entry.name}`);
    return entry.isDirectory() ? `${entry.name}/` : entry.name;
  });
  assert.deepEqual(actual.sort(), [...expected].sort(), `Files in ${directory || "package root"}`);
}
assert.deepEqual([...manifest.files].sort(), expectedPaths["src/"].map((file) => `src/${file}`));

console.log("Verified package exports, dependency-free metadata, parity lock, TypeScript literals, ABI selector, lifecycle hooks, and file list.");
