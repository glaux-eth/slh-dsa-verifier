# ABI, gas and example reference

For copy-paste setup through Solidity, ERC-7913 or npm, start with the [integration guide](INTEGRATION_GUIDE.md).

`GlauxSlhVerifier` verifies Pure `SLH-DSA-SHA2-128s` signatures on the EVM. Version `v0.2.0` and the integration examples are unaudited. Use them only on testnets or in local tests. The [testnet deployments](../README.md#testnet-deployments) are candidates (`canonical: false`). [Security policy](../SECURITY.md) · [Audit request](../AUDIT_REQUEST.md)

## Install and deploy

Run this in your Foundry project.

```sh
forge install glaux-eth/slh-dsa-verifier@v0.2.0
```

Add this line to your project's `remappings.txt` and use Solidity `0.8.28`.

```text
slh-dsa-verifier/=lib/slh-dsa-verifier/src/
```

Deploy `GlauxSlhVerifier` with no constructor arguments or use a deployment whose runtime matches the parity lock. To reproduce the locked artifact, compile the verifier with Solidity `0.8.28+commit.7893614a`, the `prague` EVM target, the optimizer enabled with `10,000` runs, `via_ir = false`, and `bytecode_hash = "none"`. On an L2 or custom EVM, confirm support for the locked runtime and the standard SHA-256 precompile at `0x02`. [Verifier source](../src/GlauxSlhVerifier.sol) · [Build settings](../foundry.toml) · [Parity lock](../parity.lock.json)

## ABI and signing inputs

```solidity
function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
    external
    view
    returns (bool);
```

The wire format is selector `0x3187b2d4` followed by the standard Solidity ABI encoding of four dynamic `bytes` values in the order shown. Use `abi.encodeCall(ISlhDsaVerifier.verifyPure, (pk, ctx, m, sig))` for a low-level call. [Interface](../src/ISlhDsaVerifier.sol#L5-L15)

| Argument | Size | What to pass |
| --- | ---: | --- |
| `pk` | 32 B | Raw `PK.seed` followed by `PK.root`, 16 B each |
| `ctx` | 0–255 B | The exact context bytes supplied to the Pure signer. Use `0x` for an empty context. |
| `m` | Arbitrary | The exact message bytes supplied to the Pure signer, including an empty message if applicable |
| `sig` | 7,856 B | Raw `SLH-DSA-SHA2-128s` signature bytes |

The verifier constructs `0x00 || uint8(ctx.length) || ctx || m` internally. Pass `ctx` and `m` separately and select Pure mode in the signer. If the wallet signs an application-defined digest, pass its raw bytes as `m` and apply the same digest construction on both sides. The verifier checks the signature against the supplied key. The wallet must select the authorized key and bind the signed message to the intended action and replay policy. [Pure entry point](../src/GlauxSlhVerifier.sol#L13-L30) · [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)

The verifier is `STATICCALL`-safe. A successful call returns a canonical ABI `bool`, encoded as exactly 32 bytes containing `0` or `1`. With sufficient gas and a functioning SHA-256 precompile, an ABI-decoded signature mismatch or invalid key, context, or signature length returns `false` without reverting. Malformed ABI data, SHA-256 call failure, or insufficient gas can cause a revert. Treat any failed call or malformed return as a failed verification. [Core tests](../test/GlauxSlhVerifier.t.sol#L55-L116)

### Call from Solidity

Deploy this caller with the verifier address. It checks the deployed runtime against the lock and accepts only a successful call returning exactly one word equal to `1`.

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

### Call from a wallet or tool

Set `SLH_VERIFIER` to the verified address on your RPC network and pass the binary inputs as `0x`-prefixed hex. The example uses an empty signing context.

```sh
cast call "$SLH_VERIFIER" 'verifyPure(bytes,bytes,bytes,bytes)(bool)' \
  "$SLH_PUBLIC_KEY" 0x "$SLH_MESSAGE" "$SLH_SIGNATURE" --rpc-url "$SLH_RPC_URL"
```

## Calldata and gas

The figures below use `openssl-message-32`, a 32-byte message with an empty context. The Solidity figures are identical on Prague and Osaka. For the standard ABI call, the total is `8,164 + pad32(ctx.length) + pad32(m.length)` bytes, where `pad32(n) = 32 * ceil(n / 32)`. This includes the selector, offsets, length words, and padding. [Pinned benchmark report](https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/reproduction.md) · [Raw gas data](https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/gas.csv)

| Solidity `verifyPure` metric | Value | Measurement boundary |
| --- | ---: | --- |
| ABI calldata | 8,196 B | 295 zero bytes and 7,901 nonzero bytes |
| Verifier-frame gas | 826,860 | Measured inside the verifier `STATICCALL` frame. Add outer call and account execution costs for your integration. |
| EIP-7623 standalone calldata floor | 339,990 gas | `21,000 + 10 * T`, where `T = zero_bytes + 4 * nonzero_bytes` |
| Standalone transaction estimate | ~975,456 gas | `21,000 + max(4 * T + execution_gas, 10 * T)`. Execution determines the total for this fixture. |

Estimate gas against the actual signed payload and the full account transaction. The EIP-7623 floor applies to the outer transaction's complete calldata. Include any separate data fee charged by the target L2. [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) · [Example L2 fee model](https://docs.optimism.io/op-stack/transactions/fees)

**Check input lengths before broadcasting.** In the [benchmark data](https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/gas.csv), `verifyPure` rejected invalid key lengths in 1,263 gas, invalid signature lengths in 1,277 gas and oversized contexts in 1,288 gas. Those figures cover only the verifier frame. The 256-byte context in `ctxneg-255-extended-00` still incurs a standalone transaction floor of 350,380 gas. Validate lengths locally and simulate the transaction with `eth_call`.

**ERC-4337 canonical mempool.** ERC-7562 `LIM-060` requires `verificationGasLimit` to be strictly below `500,000`. The Solidity verifier frame alone exceeds that cap. `LIM-010` also limits the entire ABI-encoded packed UserOperation to `8,192` bytes. A `PackedUserOperation` carrying the raw 7,856-byte signature already occupies 8,320 bytes when encoded as a single ABI argument, even with empty `initCode`, `callData`, and `paymasterAndData`. Use a native transaction path outside ERC-4337 validation, such as a relayer calling an account entry point in a regular transaction, or use a chain-supported native precompile as the verification path where the bundler accepts it and the full operation meets both limits. A native precompile reduces verification gas. Meeting the size cap also requires a different signature transport. Any path that can fall back to the Solidity verifier needs a budget outside the canonical validation cap. [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337) · [ERC-7562 limitations](https://eips.ethereum.org/EIPS/eip-7562#limitations)

## Integration examples

Use the [example sources](../examples/README.md) from `v0.2.0` for the instructions below. All four constructors check the verifier against the [locked `v0.1.0` runtime hash](../parity.lock.json). The examples bundled with the `v0.1.0` tag predate that check. The `v0.1.0` Safe signer uses a different digest and context, and the `v0.1.0` rescue delegate has a different `sweep` interface and signing format.

### Safe contract signer

1. Deploy `SafeSlhSignerExample(verifier, publicKey)`, where `publicKey` is the 32-byte SLH-DSA key. Register the signer contract address as a Safe owner and use the Safe version's contract-signature flow.
2. Pure-sign `keccak256(abi.encode("safe-slh-example-v2", chainId, signerAddress, digest))` with the ASCII context `safe-slh-example-v2`. Use the deployed signer address and target chain ID. For `isValidSignature(bytes32,bytes)`, `digest` is the supplied Safe digest and the success value is `0x1626ba7e`. For the legacy `isValidSignature(bytes,bytes)`, `digest` is `keccak256(data)` of the Safe-provided preimage and the success value is `0x20c13b0b`. Both return `0xffffffff` for a signature mismatch. [Signer overloads](../examples/SafeSlhSignerExample.sol)
3. Use a Safe contract-signature entry with `r` set to the padded signer contract address, `s` set to the offset of the dynamic payload, and `v = 0`. The dynamic part is a 32-byte signature length followed by the raw SLH-DSA signature. Sort the entries by signer address and calculate the offset from the start of the combined signatures. [Safe contract signatures](https://docs.safe.global/advanced/smart-account-signatures#contract-signature-eip-1271) · [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271)

The Safe enforces its own threshold and execution policy. To make control post-quantum, retire classical owner authority at the Safe level, including any threshold, module, or recovery path that could still authorize execution or restore classical control. The tests exercise both overloads and reject replay across chains and signer addresses. Test the full transaction and message-signature flows with your deployed Safe version, including owner routing through `CompatibilityFallbackHandler` if you use it. [Safe fixtures](../test/IntegrationExamples.t.sol) · [Safe fallback handler](https://github.com/safe-fndn/safe-smart-account/blob/main/contracts/handler/CompatibilityFallbackHandler.sol)

### EIP-7702 rescue delegate

1. Deploy `Eip7702SlhDelegateExample(verifier, publicKey, account)` for the specific EOA. Have that EOA authorize delegation to the implementation on the target chain. The delegated EOA can receive plain ETH transfers. A relayer calls `sweep(address payable recipient, uint64 nonce, uint64 deadline, bytes signature)` on the delegated EOA address. [Delegate source](../examples/Eip7702SlhDelegateExample.sol) · [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702)
2. Read `sweepNonce()` on the delegated EOA and choose a Unix timestamp deadline. Pure-sign `keccak256(abi.encode(chainId, account, implementation, recipient, nonce, deadline))` with the ASCII context `eip7702-rescue-example-v2`. `rescueDigest(recipient, nonce, deadline)` computes this digest using the implementation address captured at deployment. The sweep requires the configured account, a recipient distinct from zero and the account, the current nonce, and `block.timestamp <= deadline`.
3. Before sending the full balance, the delegate sets a one-time flag and increments the nonce in the account's ERC-7201 namespace `glaux.example.eip7702.slh.v1`. A failed transfer rolls back both writes. The fixture checks funding, implementation binding, expiration, and nonce replay. [Rescue fixture](../test/IntegrationExamples.t.sol) · [ERC-7201](https://eips.ethereum.org/EIPS/eip-7201)

EIP-7702 leaves the EOA's `secp256k1` authority active. The original key can still send transactions and change or clear the delegation. Permanent revocation requires a protocol mechanism such as the proposed EIP-7851 on a chain that activates it. Use this example as a one-time rescue route. [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) · [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851)

ERC-1271 support depends on the active delegate implementing `isValidSignature`. This sweep-only delegate exposes no ERC-1271 entry point. Integrations that select ERC-1271 solely from the presence of code can reject the delegated EOA's ordinary ECDSA signatures. [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) · [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702)

### ERC-7579 validator hooks

1. Deploy `Erc7579SlhValidatorExample(verifier, publicKey, account)` for one host account. Route calls from that account. The snippet exposes validation hooks. Integrate the host's module lifecycle, validator routing, and authorization policy before installing a validator. [Validator source](../examples/Erc7579SlhValidatorExample.sol) · [ERC-7579](https://eips.ethereum.org/EIPS/eip-7579)
2. For `validateUserOp`, Pure-sign the EntryPoint's exact 32-byte UserOp hash with `erc7579-userop-example-v1` and put the raw signature in `userOp.signature`. The hook requires both `msg.sender` and `userOp.sender` to match the pinned account. It returns `0` on success and `1` on a caller, sender, or signature mismatch. Account for the canonical mempool limits above when choosing a transport.
3. For `isValidSignatureWithSender`, Pure-sign the raw 32-byte `keccak256(abi.encode(chainId, account, sender, hash))` with `erc7579-signature-example-v1`. The host supplies the original ERC-1271 caller as `sender`. The hook accepts calls from the pinned account and returns `0x1626ba7e` on success or `0xffffffff` on a caller or signature mismatch. [Validator fixtures](../test/IntegrationExamples.t.sol)

Post-quantum control requires retiring classical authority at the host level. Review every validator, executor, recovery, upgrade, and module-management path for the ability to authorize an action or re-enable a classical owner.

### Native precompile with Solidity fallback

1. Deploy `PrecompileFallbackExample(verifier, nativeTarget, nativeGasLimit)` with a trusted, active chain-specific target that implements the draft EIP-8538 SHA2-128s wire protocol. Use the chain's documented address and gas schedule. A zero target disables native calls. The constructor rejects targets with code, and the adapter checks again immediately before each native call. A target that gains deployed code or an EIP-7702 delegation uses the Solidity fallback. [Adapter source](../examples/PrecompileFallbackExample.sol) · [EIP-8538 proposal](https://github.com/ethereum/EIPs/pull/12812/files)
2. For an empty context, the adapter sends `pk || sig || m` with no selector, padding, or length words. That is `7,888 + m.length` bytes, or `7,920` bytes for a 32-byte message. The call caps forwarded gas and copies at most 32 bytes of returndata. A successful call returning exactly 32 bytes with word `1` accepts. Word `0` is a final rejection. Select Pure mode with an empty context on the signer and put any application domain binding in the signed message.
3. A failed call, wrong return length, or word greater than `1` triggers the Solidity fallback. A nonempty context goes directly to Solidity with the original context and message. Budget for both the capped native attempt and the full Solidity call on this route. The fixtures mock responses at a codeless address and check fallback behavior and final rejection. Test the actual native target with positive and negative vectors on the intended chain before enabling it. [Transport fixtures](../test/IntegrationExamples.t.sol)
