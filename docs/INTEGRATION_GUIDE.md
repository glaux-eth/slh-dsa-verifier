# Smart-account and wallet integration guide

Verify a FIPS 205 Pure `SLH-DSA-SHA2-128s` (SPHINCS+) signature from a contract, an ERC-7913 account, or a JavaScript or TypeScript client. The [ABI and gas reference](INTEGRATION.md) covers signing inputs, calldata costs and the other example contracts.

**Unaudited. Testnets and local tests only.** All four deployments are testnet candidates (`canonical: false`). [Security policy](../SECURITY.md)

| Path | Use it when | Signed message |
| --- | --- | --- |
| [1. Direct `STATICCALL`](#1-direct-staticcall) | Your contract manages its own keys and message format | Any bytes, with a context of 0 to 255 bytes |
| [2. ERC-7913 adapter](#2-erc-7913-adapter) | Your account or validator already accepts ERC-7913 signers | A 32-byte hash with an empty context |
| [3. npm package](#3-javascript-and-typescript) | A wallet, backend or script checks signatures through `eth_call` | Any bytes, or a 32-byte message with an empty context |

## Verifier reference

| Property | Value |
| --- | --- |
| Testnet candidate address | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| Chains | Ethereum Sepolia (`11155111`), Arbitrum Sepolia (`421614`), Base Sepolia (`84532`), OP Sepolia (`11155420`) |
| Function | `function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig) external view returns (bool)` |
| Selector | `0x3187b2d4` |
| Runtime code hash | `0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039` |
| Runtime size | 2,058 B |
| Input lengths | Public key 32 B, context 0 to 255 B, signature 7,856 B |

Both profiles compile for Prague and produce the same runtime code hash. The parity lock and the npm package list the same four testnet chain IDs. [Parity lock](../parity.lock.json) · [Deployment records](../README.md#testnet-deployments)

## 1. Direct `STATICCALL`

### Check the deployment

Set `SLH_RPC_URL` to a trusted endpoint for your testnet. Check that the chain ID matches the intended network and that the last command prints the runtime code hash from the reference table.

```sh
export SLH_VERIFIER=0x8E54Ce06A80620061bf0c54251F5F888b800CAf9
cast chain-id --rpc-url "$SLH_RPC_URL"
cast keccak "$(cast code "$SLH_VERIFIER" --rpc-url "$SLH_RPC_URL")"
```

On another test chain, deploy the locked build yourself and check the same hash. [Locked build settings](INTEGRATION.md#install-and-deploy)

### Call it from Solidity

```sh
forge install glaux-eth/slh-dsa-verifier@v0.2.0
```

Add this line to `remappings.txt` and compile with Solidity `0.8.28`.

```text
slh-dsa-verifier/=lib/slh-dsa-verifier/src/
```

```solidity
// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhDsaVerifier} from "slh-dsa-verifier/ISlhDsaVerifier.sol";

contract SlhVerificationCaller {
    bytes32 private constant VERIFIER_CODEHASH =
        0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;
    address public immutable verifier;

    constructor(address verifier_) {
        require(verifier_.codehash == VERIFIER_CODEHASH, "unexpected verifier runtime");
        verifier = verifier_;
    }

    function verify(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool)
    {
        (bool success, bytes memory result) = verifier.staticcall(
            abi.encodeCall(ISlhDsaVerifier.verifyPure, (pk, ctx, m, sig))
        );
        return success && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }
}
```

The constructor checks the verifier once. The locked verifier has no administrator, storage or upgrade mechanism.

### Handle the result

| Verifier call | Result from `SlhVerificationCaller.verify` |
| --- | --- |
| Returns `true` | `true`. The signature matches the key, context and message. |
| Returns `false` | `false`. The signature does not match or an input length is invalid. |
| Reverts, runs out of gas or returns malformed data | `false`, provided the caller has enough gas to finish. |

Malformed calldata or insufficient gas can still make the caller itself revert. Treat a revert as a failed verification. The [README example](../README.md#quickstart) uses a high-level Solidity call that propagates verifier reverts.

A `true` result says nothing about authorization. Your contract must choose the authorized key and bind the signed message to the chain, the account, the action and a nonce.

## 2. ERC-7913 adapter

[`src/Erc7913SlhVerifier.sol`](../src/Erc7913SlhVerifier.sol) implements [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) on top of the shared verifier. It ships in `v0.2.0` and works with the remapping above. Use this import in your deployment script.

```solidity
import {Erc7913SlhVerifier} from "slh-dsa-verifier/Erc7913SlhVerifier.sol";
```

The adapter exposes this verification function.

```solidity
function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
```

| Property | Value |
| --- | --- |
| Valid signature | Returns `0x024ad318`, the `verify` selector |
| Invalid signature | Returns `0xffffffff` |
| ERC-165 | `supportsInterface` returns `true` for `0x024ad318` and `0x01ffc9a7` |
| Key | 32-byte SLH-DSA public key |
| Signer encoding | `adapterAddress \|\| publicKey`, 20 + 32 bytes |

### Deploy the adapter

The optional adapter is unaudited and outside the [focused audit scope](../AUDIT_SCOPE.md). Its constructor pins the verifier address and requires the locked runtime hash. It rechecks the code hash before verification. The candidate address above belongs to the underlying verifier. After [checking that deployment](#check-the-deployment), deploy the adapter on the same testnet and record its address for the signer. The third argument, `address(0)`, disables native precompile calls.

```sh
git clone --branch v0.2.0 https://github.com/glaux-eth/slh-dsa-verifier.git
cd slh-dsa-verifier
forge create src/Erc7913SlhVerifier.sol:Erc7913SlhVerifier \
  --rpc-url "$SLH_RPC_URL" --account "$DEPLOYER_ACCOUNT" --broadcast \
  --constructor-args \
  0x8E54Ce06A80620061bf0c54251F5F888b800CAf9 \
  0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039 \
  0x0000000000000000000000000000000000000000
```

### Encode the signer and check a signature

Pass the deployed adapter to the consumer's constructor. One adapter serves any number of keys. Register the full 52-byte signer with the account and pass only the 32-byte key to `verify`.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IERC7913SignatureVerifier} from "slh-dsa-verifier/Erc7913SlhVerifier.sol";

contract Erc7913SlhConsumer {
    IERC7913SignatureVerifier public immutable adapter;

    constructor(IERC7913SignatureVerifier adapter_) {
        adapter = adapter_;
    }

    /// @notice Signer bytes to register in an ERC-7913 account.
    function encodeSigner(bytes32 publicKey) external view returns (bytes memory) {
        return abi.encodePacked(address(adapter), publicKey);
    }

    function isValid(bytes32 publicKey, bytes32 hash, bytes calldata signature) external view returns (bool) {
        return adapter.verify(abi.encodePacked(publicKey), hash, signature)
            == IERC7913SignatureVerifier.verify.selector;
    }
}
```

### Connect it to your account

The [compatibility harness](../test/Erc7913MultiSignerCompat.t.sol) models [OpenZeppelin MultiSignerERC7913](https://docs.openzeppelin.com/contracts/5.x/api/utils/cryptography#MultiSignerERC7913) with a single SLH-DSA signer and a 2-of-3 set containing one SLH-DSA signer and two ECDSA accounts. Either ECDSA account can co-sign with SLH-DSA. A plain 2-of-3 threshold also allows both ECDSA accounts to sign together. Test the full flow with the account version you use.

| Account stack | How to connect |
| --- | --- |
| OpenZeppelin `SignerERC7913` (`AccountERC7913`-style accounts) | Set the 52-byte signer as the account's signer. [OpenZeppelin signers](https://docs.openzeppelin.com/contracts/5.x/api/utils/cryptography) |
| OpenZeppelin `MultiSignerERC7913` | Register the 52-byte signer. Encode the approval as `abi.encode(signers, signatures)` with two `bytes[]` arrays. Include each participating signer once, paired with its signature at the same index. |
| ERC-7579 accounts, including Kernel | Install a validator that accepts ERC-7913 signers and configure it with the 52-byte signer. The adapter is not a module and cannot be installed directly. [ERC-7579 signature validator](https://docs.openzeppelin.com/community-contracts/api/account#ERC7579Signature) |
| Safe | Safe owners are addresses, and the adapter does not implement ERC-1271. Register [`SafeSlhSignerExample`](../examples/SafeSlhSignerExample.sol) as a contract owner instead. [Safe setup](INTEGRATION.md#safe-contract-signer) |

[`Erc7579SlhValidatorExample`](../examples/Erc7579SlhValidatorExample.sol) shows validation hooks that call the verifier without ERC-7913. It omits the module lifecycle functions, so complete those before installing it. [Validator setup](INTEGRATION.md#erc-7579-validator-hooks)

### Sign the right hash

Sign the raw 32-byte hash that the account passes to `verify`, in Pure mode with an empty context. Some accounts wrap the original hash first, for example with ERC-7739. The adapter adds no domain separation, so the hash must already bind the chain and account. Use a dedicated SLH-DSA key.

### Optional native precompile

Leave the precompile argument at `address(0)` unless your chain has a finalized precompile that takes `publicKey || signature || hash` and returns a 32-byte `0` or `1`. The adapter trusts that answer, so an incorrect target can accept invalid signatures.

| Condition | Result |
| --- | --- |
| Wrong key or signature length, or a changed verifier code hash | `0xffffffff`, with no verification call |
| Native call returns exactly 32 bytes containing `1` or `0` | Final accept or reject |
| Native call fails, returns another length, or returns a value above `1` | Falls back to the Solidity verifier |
| Target is zero or has gained code, or 1,505,000 gas or less remains | Skips the native call and uses the Solidity verifier |
| Solidity verifier reverts | `0xffffffff` |

The constructor rejects a precompile address that already has code. After building the 7,920-byte payload, the adapter subtracts 1,500,000 gas for fallback and 5,000 for overhead from the available gas. It caps the native call at 25,000,000 gas. The [adapter tests](../test/Erc7913SlhVerifier.t.sol) mock native verdicts and use the EVM's modular exponentiation precompile to test fallback after gas exhaustion.

```sh
forge test --offline --match-path 'test/Erc7913*.t.sol'
```

## 3. JavaScript and TypeScript

[`@glaux-eth/slh-dsa-verifier@0.2.0`](https://www.npmjs.com/package/@glaux-eth/slh-dsa-verifier/v/0.2.0) is an ESM package with TypeScript declarations and zero runtime dependencies. It encodes calls and decodes results. It does not generate keys or sign. The functions below call the verifier directly. For the ERC-7913 helpers added in `0.2.0`, see the [package README](../packages/npm/README.md#erc-7913-adapter).

```sh
npm i @glaux-eth/slh-dsa-verifier@0.2.0
```

| Function | Argument order |
| --- | --- |
| `encodeVerifyMessage32Calldata` | `(publicKey, message32, signature)`, empty context |
| `encodeVerifyPureCalldata` | `(publicKey, context, message, signature)` |
| `decodeVerifyPureReturn` | `(returnData)` |

Use an EIP-1193 provider connected to the intended testnet. The function checks membership in the package's four-chain allowlist and compares the deployed bytecode before sending `eth_call`. If your application requires a specific chain, also compare the chain ID with the one you expect.

```ts
import {
  CANONICAL_CANDIDATE_ADDRESS,
  GLAUX_SLH_VERIFIER_RUNTIME_BYTECODE,
  TESTNET_CANDIDATE_CHAIN_IDS,
  decodeVerifyPureReturn,
  encodeVerifyMessage32Calldata,
  type BytesLike,
} from "@glaux-eth/slh-dsa-verifier";

interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
}

export async function verifyMessage32(
  provider: Eip1193Provider,
  publicKey: BytesLike,
  message32: BytesLike,
  signature: BytesLike,
): Promise<boolean> {
  const chainId = await provider.request({ method: "eth_chainId" });
  if (
    typeof chainId !== "string" ||
    !/^0x[0-9a-f]+$/i.test(chainId) ||
    !TESTNET_CANDIDATE_CHAIN_IDS.some((id) => id === Number(chainId))
  ) {
    throw new Error("Unsupported testnet chain ID");
  }

  const code = await provider.request({
    method: "eth_getCode",
    params: [CANONICAL_CANDIDATE_ADDRESS, "latest"],
  });
  if (
    typeof code !== "string" ||
    code.toLowerCase() !== GLAUX_SLH_VERIFIER_RUNTIME_BYTECODE.toLowerCase()
  ) {
    throw new Error("Unexpected verifier runtime bytecode");
  }

  const data = encodeVerifyMessage32Calldata(publicKey, message32, signature);
  const returnData = await provider.request({
    method: "eth_call",
    params: [{ to: CANONICAL_CANDIDATE_ADDRESS, data }, "latest"],
  });
  if (typeof returnData !== "string") {
    throw new Error("Unexpected eth_call response");
  }
  return decodeVerifyPureReturn(returnData);
}
```

Byte arguments accept `Uint8Array` or `0x`-prefixed hex with an even number of digits. The helpers throw `TypeError` for malformed hex or unsupported types and `RangeError` for incorrect byte lengths or a noncanonical boolean result. Treat any error or failed call as a failed verification. For a nonempty context or a message of another length, use `encodeVerifyPureCalldata`. [Package README](../packages/npm/README.md)

These checks trust the RPC endpoint. A dishonest endpoint can return the expected bytecode and a false verdict, so use a node you trust.

## Before you integrate

- **Budget gas for the full transaction.** With a 32-byte message and empty context, `verifyPure` takes 8,196 B of calldata. The `openssl-message-32` fixture used 826,860 gas inside the verifier, giving a standalone estimate of 975,456 gas. Gas varies with the signature and calldata. Simulate the full account transaction and include any L2 data fees. [Calldata and gas](INTEGRATION.md#calldata-and-gas)
- **Do not rely on the canonical ERC-4337 mempool.** A UserOperation carrying the raw signature is at least 8,320 B, above the 8,192 B limit in ERC-7562. Solidity verification also exceeds the 500,000 verification gas limit. Use a regular transaction through a relayer, or a bundler that explicitly accepts both.
- **Check lengths before broadcasting.** Early rejection saves execution gas, but the transaction still pays for the calldata it carries.
- **Remove classical bypasses.** An ECDSA owner, module or recovery path that can still act alone leaves the account with classical security.
- **Test rejection as well as acceptance.** Cover a changed message, key and signature, the wrong chain and a replayed nonce.
