# @glaux-eth/slh-dsa-verifier

The zero-dependency ESM package for the Glaux Ethereum and EVM verifier for Pure SLH-DSA-SHA2-128s (SPHINCS+, FIPS 205). It includes the contract ABI, deployment bytecode, runtime code hash, and TypeScript declarations. Version 0.2.0 adds the ABI, calldata, return and signer helpers for the optional ERC-7913 adapter. [Changelog](https://github.com/glaux-eth/slh-dsa-verifier/blob/v0.2.0/CHANGELOG.md)

**Unaudited. Testnets and local tests only.**

```sh
npm install @glaux-eth/slh-dsa-verifier@0.2.0
```

## Encode an `eth_call`

```js
import {
  CANONICAL_CANDIDATE_ADDRESS,
  GLAUX_SLH_VERIFIER_RUNTIME_BYTECODE,
  TESTNET_CANDIDATE_CHAIN_IDS,
  decodeVerifyPureReturn,
  encodeVerifyPureCalldata,
} from "@glaux-eth/slh-dsa-verifier";

async function verifyOnTestnet(provider, publicKey, context, message, signature) {
  const chainId = await provider.request({ method: "eth_chainId" });
  if (
    typeof chainId !== "string" ||
    !/^0x[0-9a-f]+$/i.test(chainId) ||
    !TESTNET_CANDIDATE_CHAIN_IDS.includes(Number(chainId))
  ) {
    throw new Error("Unsupported testnet chain ID");
  }

  const code = await provider.request({
    method: "eth_getCode",
    params: [CANONICAL_CANDIDATE_ADDRESS, "latest"],
  });
  if (typeof code !== "string" || code.toLowerCase() !== GLAUX_SLH_VERIFIER_RUNTIME_BYTECODE.toLowerCase()) {
    throw new Error("Unexpected verifier runtime bytecode");
  }

  const data = encodeVerifyPureCalldata(publicKey, context, message, signature);
  const returnData = await provider.request({
    method: "eth_call",
    params: [{ to: CANONICAL_CANDIDATE_ADDRESS, data }, "latest"],
  });
  return decodeVerifyPureReturn(returnData);
}
```

Arguments accept `Uint8Array` or even-length, `0x`-prefixed hex. Pass the original message bytes and the same context used to sign them. The public key is 32 bytes, the context is 0–255 bytes, and the signature is 7,856 bytes.

`encodeVerifyMessage32Calldata(publicKey, message32, signature)` handles a 32-byte message signed with empty context. Both encoders return lowercase hex calldata. The helpers also have a dedicated `@glaux-eth/slh-dsa-verifier/calldata` entry point.

Malformed input throws `TypeError` and invalid lengths throw `RangeError`. The decoder accepts exactly one 32-byte ABI word with value 0 or 1. It throws `RangeError` for a non-canonical ABI boolean. Treat a reverted call or malformed response as a failed verification.

## ERC-7913 adapter

These helpers require version 0.2.0 or later. They target a deployment of [`Erc7913SlhVerifier`](https://github.com/glaux-eth/slh-dsa-verifier/blob/v0.2.0/docs/INTEGRATION_GUIDE.md#2-erc-7913-adapter), for example as a signer in OpenZeppelin `MultiSignerERC7913`. The adapter source ships in the repository's `v0.2.0` release as `src/Erc7913SlhVerifier.sol`. The adapter is a separate contract from the verifier above. Passing the verifier address as the adapter address produces a signer that cannot verify. The adapter is outside the focused audit scope, and this package does not include its address or bytecode. Deploy it yourself on a testnet and check the chain ID and deployment before use.

```js
import {
  decodeErc7913VerifyReturn,
  encodeErc7913Signer,
  encodeErc7913VerifyCalldata,
} from "@glaux-eth/slh-dsa-verifier";

async function checkErc7913Signature(provider, adapterAddress, publicKey, hash, signature) {
  // The 52-byte signer to register with the account.
  const signer = encodeErc7913Signer(adapterAddress, publicKey);
  const data = encodeErc7913VerifyCalldata({ key: publicKey, hash, signature });
  const returnData = await provider.request({
    method: "eth_call",
    params: [{ to: adapterAddress, data }, "latest"],
  });
  return { signer, valid: decodeErc7913VerifyReturn(returnData) };
}
```

The key and hash are 32 bytes each and the signature is 7,856 bytes. Sign the raw 32-byte hash in Pure mode with an empty context. The hash must already bind the chain and account.

`decodeErc7913VerifyReturn` returns `true` for `0x024ad318` and `false` for `0xffffffff`, each padded with 28 zero bytes. Any other response throws, including the empty response from an address without code. `encodeErc7913Signer` returns `adapterAddress || publicKey` and does not check the address's EIP-55 checksum. `ERC7913_SLH_VERIFIER_ABI` covers `verify` and `supportsInterface`.

## Contract ABI and bytecode

| Property | Value |
| --- | --- |
| Function | `verifyPure(bytes,bytes,bytes,bytes)` |
| Selector | `0x3187b2d4` |
| Argument order | Public key, context, message, signature |
| Return | `bool` |
| Runtime bytecode | 2,058 B |
| Creation bytecode | 2,086 B |

`GLAUX_SLH_VERIFIER_ABI` includes the function and the `Sha256PrecompileFailed()` error. Use `GLAUX_SLH_VERIFIER_CREATION_BYTECODE` to deploy the verifier without constructor arguments. The package exports runtime and creation bytecode, sizes, and Keccak-256 code hashes from the locked build. See the [parity lock](https://github.com/glaux-eth/slh-dsa-verifier/blob/v0.2.0/parity.lock.json).

## Sepolia testnet candidates

The shared candidate address is `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` and has status `canonical: false`. **The verifier is unaudited.** Use these candidates for testing only. Check the chain ID and compare the deployed bytecode with `GLAUX_SLH_VERIFIER_RUNTIME_BYTECODE` before calling, as shown above.

| Network | Chain ID | Deployment status |
| --- | ---: | --- |
| Ethereum Sepolia | 11155111 | Recorded in the parity lock |
| Arbitrum Sepolia | 421614 | Recorded in the parity lock |
| Base Sepolia | 84532 | Recorded in the parity lock |
| OP Sepolia | 11155420 | Recorded in the parity lock |

## Development

From the repository root, run the generator after the locked Foundry artifact is available at `out/GlauxSlhVerifier.sol/GlauxSlhVerifier.json`.

```sh
node packages/npm/scripts/generate-artifact.mjs
node packages/npm/scripts/check-package.mjs
node --test packages/npm/test/calldata.test.mjs
```

The generator checks the source SHA-256 digests and both bytecode sizes and Keccak-256 hashes against the parity lock. The package check works with the committed bytecode modules.
