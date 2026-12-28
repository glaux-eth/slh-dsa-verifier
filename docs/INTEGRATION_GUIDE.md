# Smart-account and wallet integration guide

Verify a FIPS 205 Pure `SLH-DSA-SHA2-128s` (SPHINCS+) signature from a Solidity contract, an ERC-7913 account, or a JavaScript or TypeScript client.

**Unaudited. Testnets and local tests only.** All four deployments are testnet candidates (`canonical: false`). [Security policy](../SECURITY.md) · [Audit request](../AUDIT_REQUEST.md)

| Path | Use it when | Signed message |
| --- | --- | --- |
| [1. Direct `STATICCALL`](#1-direct-staticcall) | Your contract manages its own keys and message format | Any bytes, with a context of 0 to 255 bytes |
| [2. ERC-7913 adapter](#2-erc-7913-adapter) | Your account or validator already accepts ERC-7913 signers | A 32-byte hash with an empty context |
| [3. JavaScript and TypeScript](#3-javascript-and-typescript) | A wallet, backend or script checks signatures through `eth_call` | Any bytes, or a 32-byte message with an empty context |
| [Calldata and gas](#calldata-and-gas) | Budgeting transaction fees, early length checks, or ERC-4337 limits | — |
| [Integration examples](#integration-examples) | Safe, EIP-7702 rescue delegate, ERC-7579 hooks, or precompile fallback | Example-specific digests |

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

Both Foundry profiles compile for Prague and produce the same runtime code hash. The parity lock and the npm package list the same four testnet chain IDs. [Parity lock](../parity.lock.json) · [Deployment records](../README.md#testnet-deployments)

### ABI and signing inputs

The wire format is selector `0x3187b2d4` followed by the standard Solidity ABI encoding of four dynamic `bytes` values in the order below. Use `abi.encodeCall(ISlhDsaVerifier.verifyPure, (pk, ctx, m, sig))` for a low-level call. [Interface](../src/ISlhDsaVerifier.sol#L5-L15)

| Argument | Size | What to pass |
| --- | ---: | --- |
| `pk` | 32 B | Raw `PK.seed` followed by `PK.root`, 16 B each |
| `ctx` | 0–255 B | Exact context bytes supplied to the Pure signer; use `0x` for an empty context |
| `m` | Arbitrary | Exact message bytes supplied to the Pure signer, including an empty message if applicable |
| `sig` | 7,856 B | Raw `SLH-DSA-SHA2-128s` signature bytes |

The verifier constructs `0x00 || uint8(ctx.length) || ctx || m` internally. Pass `ctx` and `m` separately and select Pure mode in the signer. If the wallet signs an application-defined digest, pass its raw bytes as `m` and apply the same digest construction on both sides. The verifier checks only signature validity against `pk`; the caller must enforce key authorization, domain binding, and replay protection. [Pure entry point](../src/GlauxSlhVerifier.sol#L13-L30) · [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)

The verifier is `STATICCALL`-safe. A successful call returns a canonical ABI `bool`, encoded as exactly 32 bytes containing `0` or `1`. With sufficient gas and a working SHA-256 precompile, an ABI-decoded signature mismatch or invalid key, context, or signature length returns `false` without reverting. Malformed ABI data, SHA-256 call failure, or insufficient gas can revert. Treat any failed call or malformed return as a failed verification. [Core tests](../test/GlauxSlhVerifier.t.sol#L55-L144)

### Locked build settings

Deploy `GlauxSlhVerifier` with no constructor arguments, or use a deployment whose runtime matches the parity lock. To reproduce the locked artifact on another test chain, compile with Solidity `0.8.28+commit.7893614a`, the `prague` EVM target, optimizer enabled with `10,000` runs, `via_ir = false`, and `bytecode_hash = "none"`. On an L2 or custom EVM, confirm support for the locked runtime and the standard SHA-256 precompile at `0x02`. [Verifier source](../src/GlauxSlhVerifier.sol) · [Build settings](../foundry.toml) · [Parity lock](../parity.lock.json)

## 1. Direct `STATICCALL`

### Check the deployment

Set `SLH_RPC_URL` to a trusted endpoint for your testnet. Check that the chain ID matches the intended network and that the last command prints the runtime code hash from the reference table.

```sh
export SLH_VERIFIER=0x8E54Ce06A80620061bf0c54251F5F888b800CAf9
cast chain-id --rpc-url "$SLH_RPC_URL"
cast keccak "$(cast code "$SLH_VERIFIER" --rpc-url "$SLH_RPC_URL")"
```

On another test chain, deploy the [locked build](#locked-build-settings) yourself and check the same hash.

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

The constructor checks the verifier once. The locked verifier has no administrator, storage, or upgrade mechanism.

### Call from a wallet or CLI

Set `SLH_VERIFIER` to the verified address on your RPC network and pass the binary inputs as `0x`-prefixed hex. This example uses an empty signing context.

```sh
cast call "$SLH_VERIFIER" 'verifyPure(bytes,bytes,bytes,bytes)(bool)' \
  "$SLH_PUBLIC_KEY" 0x "$SLH_MESSAGE" "$SLH_SIGNATURE" --rpc-url "$SLH_RPC_URL"
```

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
| Safe | Safe owners are addresses, and the adapter does not implement ERC-1271. Register [`SafeSlhSignerExample`](../examples/SafeSlhSignerExample.sol) as a contract owner instead. [Safe setup](#safe-contract-signer) |

[`Erc7579SlhValidatorExample`](../examples/Erc7579SlhValidatorExample.sol) shows validation hooks that call the verifier without ERC-7913. It omits the module lifecycle functions, so complete those before installing it. [Validator setup](#erc-7579-validator-hooks)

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

## Calldata and gas

The figures below use `openssl-message-32`, a 32-byte message with an empty context. The Solidity figures are identical on Prague and Osaka. For the standard ABI call, total calldata is `8,164 + pad32(ctx.length) + pad32(m.length)` bytes, where `pad32(n) = 32 * ceil(n / 32)`. This includes the selector, offsets, length words, and padding. [Pinned benchmark report](https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/reproduction.md) · [Raw gas data](https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/gas.csv)

| Solidity `verifyPure` metric | Value | Measurement boundary |
| --- | ---: | --- |
| ABI calldata | 8,196 B | 295 zero bytes and 7,901 nonzero bytes |
| Verifier-frame gas | 826,860 | Measured inside the verifier `STATICCALL` frame; add outer call and account execution costs |
| EIP-7623 standalone calldata floor | 339,990 gas | `21,000 + 10 * T`, where `T = zero_bytes + 4 * nonzero_bytes` |
| Standalone transaction estimate | ~975,456 gas | `21,000 + max(4 * T + execution_gas, 10 * T)`; execution dominates for this fixture |

Estimate gas against the actual signed payload and the full account transaction. The EIP-7623 floor applies to the outer transaction's complete calldata. Include any separate data fee charged by the target L2. [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) · [Example L2 fee model](https://docs.optimism.io/op-stack/transactions/fees)

**Check input lengths before broadcasting.** In the [benchmark data](https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/gas.csv), `verifyPure` rejected invalid key lengths in 1,263 gas, invalid signature lengths in 1,277 gas, and oversized contexts in 1,288 gas inside the verifier frame. The 256-byte context in `ctxneg-255-extended-00` still incurs a standalone transaction floor of 350,380 gas. Validate lengths locally and simulate with `eth_call`.

**ERC-4337 canonical mempool.** ERC-7562 `LIM-060` requires `verificationGasLimit` to be strictly below `500,000`; the Solidity verifier frame alone exceeds that cap. `LIM-010` also caps the ABI-encoded packed UserOperation at `8,192` bytes, while a `PackedUserOperation` carrying the raw 7,856-byte signature occupies 8,320 bytes even with empty `initCode`, `callData`, and `paymasterAndData`. Use a regular transaction through a relayer, or a chain-supported native precompile and alternative transport where the bundler accepts both limits. Any path that can fall back to the Solidity verifier needs a budget outside the canonical validation cap. [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337) · [ERC-7562 limitations](https://eips.ethereum.org/EIPS/eip-7562#limitations)

## Integration examples

Use the [example sources](../examples/README.md) from `v0.2.0`. All four constructors check the verifier against the [locked `v0.1.0` runtime hash](../parity.lock.json). The examples bundled with `v0.1.0` predate that check and use older Safe and rescue signing formats.

### Safe contract signer

1. Deploy `SafeSlhSignerExample(verifier, publicKey)`, where `publicKey` is the 32-byte SLH-DSA key. Register the signer contract address as a Safe owner and use the Safe version's contract-signature flow.
2. Pure-sign `keccak256(abi.encode("safe-slh-example-v2", chainId, signerAddress, digest))` with the ASCII context `safe-slh-example-v2`. Use the deployed signer address and target chain ID. For `isValidSignature(bytes32,bytes)`, `digest` is the supplied Safe digest and the success value is `0x1626ba7e`. For the legacy `isValidSignature(bytes,bytes)`, `digest` is `keccak256(data)` of the Safe-provided preimage and the success value is `0x20c13b0b`. Both return `0xffffffff` for a signature mismatch. [Signer overloads](../examples/SafeSlhSignerExample.sol)
3. Use a Safe contract-signature entry with `r` set to the padded signer contract address, `s` set to the offset of the dynamic payload, and `v = 0`. The dynamic part is a 32-byte signature length followed by the raw SLH-DSA signature. Sort the entries by signer address and calculate the offset from the start of the combined signatures. [Safe contract signatures](https://docs.safe.global/advanced/smart-account-signatures#contract-signature-eip-1271) · [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271)

The Safe enforces its own threshold and execution policy. To make control post-quantum, retire classical owner authority at the Safe level, including any threshold, module, or recovery path that could still authorize execution or restore classical control. The tests exercise both overloads and reject replay across chains and signer addresses. Test the full transaction and message-signature flows with your deployed Safe version, including owner routing through `CompatibilityFallbackHandler` if used. [Safe fixtures](../test/IntegrationExamples.t.sol) · [Safe fallback handler](https://github.com/safe-fndn/safe-smart-account/blob/main/contracts/handler/CompatibilityFallbackHandler.sol)

### EIP-7702 rescue delegate

1. Deploy `Eip7702SlhDelegateExample(verifier, publicKey, account)` for the specific EOA. Have that EOA authorize delegation to the implementation on the target chain. The delegated EOA can receive plain ETH transfers. A relayer calls `sweep(address payable recipient, uint64 nonce, uint64 deadline, bytes signature)` on the delegated EOA address. [Delegate source](../examples/Eip7702SlhDelegateExample.sol) · [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702)
2. Read `sweepNonce()` on the delegated EOA and choose a Unix timestamp deadline. Pure-sign `keccak256(abi.encode(chainId, account, implementation, recipient, nonce, deadline))` with the ASCII context `eip7702-rescue-example-v2`. `rescueDigest(recipient, nonce, deadline)` computes this digest using the implementation address captured at deployment. The sweep requires the configured account, a recipient distinct from zero and the account, the current nonce, and `block.timestamp <= deadline`.
3. Before sending the full balance, the delegate sets a one-time flag and increments the nonce in the account's ERC-7201 namespace `glaux.example.eip7702.slh.v1`. A failed transfer rolls back both writes. The fixture checks funding, implementation binding, expiration, and nonce replay. [Rescue fixture](../test/IntegrationExamples.t.sol) · [ERC-7201](https://eips.ethereum.org/EIPS/eip-7201)

EIP-7702 leaves the EOA's `secp256k1` authority active. The original key can still send transactions and change or clear the delegation. Permanent revocation requires a protocol mechanism such as the proposed EIP-7851 on a chain that activates it. Use this example as a one-time rescue route. [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) · [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851)

ERC-1271 support depends on the active delegate implementing `isValidSignature`. This sweep-only delegate exposes no ERC-1271 entry point. Integrations that select ERC-1271 solely from the presence of code can reject the delegated EOA's ordinary ECDSA signatures. [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) · [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702)

### ERC-7579 validator hooks

1. Deploy `Erc7579SlhValidatorExample(verifier, publicKey, account)` for one host account. Route calls from that account. The snippet exposes validation hooks; integrate the host's module lifecycle, validator routing, and authorization policy before installing a validator. [Validator source](../examples/Erc7579SlhValidatorExample.sol) · [ERC-7579](https://eips.ethereum.org/EIPS/eip-7579)
2. For `validateUserOp`, Pure-sign the EntryPoint's exact 32-byte UserOp hash with `erc7579-userop-example-v1` and put the raw signature in `userOp.signature`. The hook requires both `msg.sender` and `userOp.sender` to match the pinned account. It returns `0` on success and `1` on a caller, sender, or signature mismatch. Account for the [canonical mempool limits](#calldata-and-gas) when choosing a transport.
3. For `isValidSignatureWithSender`, Pure-sign the raw 32-byte `keccak256(abi.encode(chainId, account, sender, hash))` with `erc7579-signature-example-v1`. The host supplies the original ERC-1271 caller as `sender`. The hook accepts calls from the pinned account and returns `0x1626ba7e` on success or `0xffffffff` on a caller or signature mismatch. [Validator fixtures](../test/IntegrationExamples.t.sol)

Post-quantum control requires retiring classical authority at the host level. Review every validator, executor, recovery, upgrade, and module-management path for the ability to authorize an action or re-enable a classical owner.

### Native precompile with Solidity fallback

1. Deploy `PrecompileFallbackExample(verifier, nativeTarget, nativeGasLimit)` with a trusted, active chain-specific target implementing the draft EIP-8538 SHA2-128s wire protocol. Use the chain's documented address and gas schedule. A zero target disables native calls. The constructor rejects targets with code. The adapter checks `target.code.length == 0` before allocating the payload and falls back to Solidity if the target has gained code or an EIP-7702 delegation. [Adapter source](../examples/PrecompileFallbackExample.sol) · [EIP-8538 proposal](https://github.com/ethereum/EIPs/pull/12812/files)
2. For an empty context, the adapter builds `pk || sig || m` with no selector, padding, or length words (`7,888 + m.length` bytes, or `7,920` bytes for a 32-byte message). It then skips the native call if `gasleft() <= 1_505_000` and otherwise forwards `min(gasleft() - 1_505_000, nativeGasLimit)` using the same gas reading. The reserve covers 1,500,000 gas for fallback and 5,000 for overhead. The call copies at most 32 bytes of returndata. A successful call returning exactly 32 bytes with word `1` accepts, and word `0` is a final rejection. Select Pure mode with an empty context on the signer and put application domain binding in the signed message.
3. A failed call, wrong return length, or word greater than `1` triggers the Solidity fallback. A nonempty context goes directly to Solidity with the original context and message. The fixtures mock native verdicts and use MODEXP (`0x05`) to test fallback after native gas exhaustion and when the reserve causes the native call to be skipped. Test the actual native target with positive and negative vectors on the intended chain before enabling it. [Transport fixtures](../test/IntegrationExamples.t.sol)

## Before you integrate

- **Budget gas for the full transaction.** Simulate the full account transaction, include any L2 data fees, and check the [calldata and gas breakdown](#calldata-and-gas).
- **Do not rely on the canonical ERC-4337 mempool.** Use a regular transaction through a relayer, or a bundler that explicitly accepts both the raw signature size and verification gas.
- **Check lengths before broadcasting.** Early rejection saves execution gas, but the transaction still pays for the calldata it carries.
- **Remove classical bypasses.** An ECDSA owner, module, or recovery path that can still act alone leaves the account with classical security.
- **Test rejection as well as acceptance.** Cover a changed message, key, and signature, the wrong chain, and a replayed nonce.
