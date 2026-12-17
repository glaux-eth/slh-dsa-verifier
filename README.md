# SLH-DSA verifier

`GlauxSlhVerifier` verifies Pure SLH-DSA-SHA2-128s signatures on the EVM. The frozen [`v0.1.0` core](AUDIT_SCOPE.md) has a 2,058 B runtime, 127 SLOC and zero storage slots. It calls only the SHA-256 precompile.

**Unaudited** · [MIT license](LICENSE) · [Ethereum Research discussion](https://ethresear.ch/t/26347)

| Start here | What you'll find |
| --- | --- |
| [Foundry quickstart](#quickstart) | Install the standalone verifier and call `verifyPure` from Solidity. |
| [Standalone npm package](packages/npm/) | Use `@glaux-eth/slh-dsa-verifier@0.1.0` from JavaScript or TypeScript. |
| [ERC-7913 adapter](#erc-7913-adapter) | Connect OpenZeppelin accounts, multisigners and compatible ERC-7579 validators. |
| [Integration examples](examples/README.md) | Safe, EIP-7702, ERC-7579 and native precompile fallback. |
| [SLH-DSA Capability Fragments](#slh-dsa-capability-fragments) | Experiment with shared spending limits and a duress freeze. |
| [One-page Audit Co-Funding brief](docs/AUDIT_COFUNDING.md) | Help fund an independent audit and one remediation retest. |

## Install

### Quickstart

```sh
forge install glaux-eth/slh-dsa-verifier@v0.1.0
```

Use Solidity `0.8.28` and add `slh-dsa-verifier/=lib/slh-dsa-verifier/src/` to your Foundry remappings.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxSlhVerifier} from "slh-dsa-verifier/GlauxSlhVerifier.sol";
import {ISlhDsaVerifier} from "slh-dsa-verifier/ISlhDsaVerifier.sol";

contract Example {
    ISlhDsaVerifier public immutable verifier = ISlhDsaVerifier(address(new GlauxSlhVerifier()));

    function verify(bytes calldata pk, bytes calldata ctx, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return verifier.verifyPure(pk, ctx, message, signature);
    }
}
```

Pass the raw message and its signing context. Use an empty context when the signer used an empty context. A signature mismatch or invalid input length returns `false`. A failed SHA-256 precompile call or exhausted gas can revert. Treat a revert as a failed verification.

### JavaScript and TypeScript

```sh
npm install @glaux-eth/slh-dsa-verifier
```

The [standalone ESM package](packages/npm/README.md) includes the ABI, deployment and runtime bytecode, code hashes, TypeScript declarations and calldata helpers with zero runtime dependencies. The [`eth_call` example](packages/npm/README.md#encode-an-eth_call) checks the chain ID and runtime before calling `encodeVerifyPureCalldata(publicKey, context, message, signature)`.

## Specifications

| Property | Value |
| --- | --- |
| Parameter set | SLH-DSA-SHA2-128s |
| Standard | [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205), Algorithm 24 (Pure) and Algorithm 20 (internal verification) |
| Public key | 32 bytes |
| Signature | 7,856 bytes |
| Context | 0 to 255 bytes |
| Runtime bytecode | 2,058 bytes |
| Build parity | Prague and Osaka profiles produce byte-identical initcode and runtime. Both compile for Prague. |
| [NIST ACVP Pure samples](test/GlauxSlhVerifier.t.sol) | 14/14 expected verdicts (2 accepted, 12 rejected). These samples carry no FIPS certification. |
| Verification gas | 763k–900k in the [Glaux v0.4.0 measurements](https://github.com/glaux-eth/glaux/releases/tag/v0.4.0) |
| Benchmark verification gas | Approximately 758k–880k for accepted signatures (median 831,665), with a worst-case full verification of 1,148,620 gas on both Prague and Osaka. [fips205-evm-bench `063fc5d`](https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/reproduction.md) |
| Storage | 0 slots |
| Precompiles | SHA-256 (`0x02`) only |

## Audit Scope

The [focused audit scope](AUDIT_SCOPE.md) covers only the frozen verifier and interface, with 120 SLOC in [`GlauxSlhVerifier.sol`](src/GlauxSlhVerifier.sol) and 7 SLOC in [`ISlhDsaVerifier.sol`](src/ISlhDsaVerifier.sol). The npm package, examples and fragment experiments are outside scope.

See the [Lot A audit request](AUDIT_REQUEST.md) for the pinned release, review priorities, and reporting requirements.
The [audit co-funding brief](docs/AUDIT_COFUNDING.md) summarizes the evidence and proposed public reports. Coordinate funding in [GitHub issue #1](https://github.com/glaux-eth/slh-dsa-verifier/issues/1).

## Cross-Ecosystem Integration Examples

The [developer integration guide](docs/INTEGRATION.md) covers signing inputs, ABI calls, gas budgeting and account security. Use the [unaudited examples](examples/README.md) on `main` for testing alongside the frozen `v0.1.0` verifier.

### ERC-7913 adapter

Use [`Erc7913SlhVerifier.sol`](examples/Erc7913SlhVerifier.sol) with `AccountERC7913`-style accounts built with OpenZeppelin [`SignerERC7913` or `MultiSignerERC7913`](https://docs.openzeppelin.com/contracts/5.x/api/utils/cryptography), or with [ERC-7579 validators that accept ERC-7913 signers](https://docs.openzeppelin.com/community-contracts/api/account#ERC7579Signature).

Encode the signer as `adapterAddress || publicKey` (20 + 32 bytes). Sign the caller's domain-separated 32-byte hash in Pure mode with an empty context. Use a dedicated key. The adapter rechecks the verifier code hash on every call. Leave `precompile` at zero by default.

For ERC-4337 validation, the encoded UserOperation with the raw signature exceeds the 8,192-byte limit and Solidity verification exceeds the 500,000-gas ceiling of the [ERC-7562 canonical mempool](docs/INTEGRATION.md#calldata-and-gas).

### Other examples

- [Safe contract signer](examples/SafeSlhSignerExample.sol) supports ERC-1271 and the legacy Safe bytes overload.
- [EIP-7702 rescue delegate](examples/Eip7702SlhDelegateExample.sol) allows a one-time native ETH sweep.
- [ERC-7579-style validator](examples/Erc7579SlhValidatorExample.sol) shows UserOperation and ERC-1271 validation hooks.
- [Native precompile caller](examples/PrecompileFallbackExample.sol) falls back to Solidity on failed or malformed responses.

## SLH-DSA Capability Fragments

The [experimental policy executor](examples/fragments/SlhFragmentPolicyExecutor.sol) pins one public key per class and uses the unmodified verifier. The issuer creates fragments off chain. No fragment needs individual on-chain enrollment. Each has its own nonce and revocation bit, while the class shares a native ETH per-call cap and period budget.

| [Fragment tests](test/fragments/SlhCapabilityFragments.t.sol) | Prague (warm) | Osaka (isolated, cold) |
| --- | ---: | ---: |
| Standalone extraction (`fragmentOf`) | 5,775 gas | 8,275 gas |
| First spend (`executeFragment`) | 946,291 gas | 955,291 gas |
| Full fragment suite | 21/21 passed | 21/21 passed |

Both gas measurements use vector A (`j=5`) and exclude transaction intrinsic gas and calldata fees. The first spend already includes extraction. The [Capability Fragments guide](docs/CAPABILITY_FRAGMENTS.md) covers the [reference signer](scripts/fragments/slh_fragments.py), [fixtures](vectors/fragments/) and [reproduction commands](docs/CAPABILITY_FRAGMENTS.md#exact-reproduction-commands).

**Research and testnet only.** Fixed (tumbling) windows allow spending up to twice the period budget across a boundary. The duress freeze provides no coercion resistance. A coercer can choose the signed tag, and observers can detect the freeze on chain.

## Related projects

- [`glaux-eth/fips205-evm-bench`](https://github.com/glaux-eth/fips205-evm-bench) provides conformance and transport benchmarks.
- [`glaux-eth/glaux`](https://github.com/glaux-eth/glaux) is the reference smart account. The standalone verifier has source parity with `glaux` releases `v0.4.0`–`v0.11.0`. The frozen `v0.6.0` core contains a byte-identical `GlauxSlhVerifier.sol` with SHA-256 `671e2814d75c0f1e943a1473a84f9bd9f3cb60e45e8cb1db9849b1ea24cba357`, matching the original extraction. [Frozen core `d7dfcb46`](https://github.com/glaux-eth/glaux/tree/d7dfcb46) · [Original source `90db430`](https://github.com/glaux-eth/glaux/tree/90db430)

## Testnet deployments

The deterministic address `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` is recorded on the following testnets. Each deployment is for testing only (`canonical: false`). The verifier is unaudited. Do not use it for real funds.

| Network | Chain ID |
| --- | ---: |
| Arbitrum Sepolia | 421614 |
| Base Sepolia | 84532 |
| Ethereum Sepolia | 11155111 |
| OP Sepolia | 11155420 |

The upstream manifest records OP Sepolia as verified live. [`parity.lock.json`](parity.lock.json) preserves the original `v0.1.0` deployment records for Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia. [Glaux Tier 1 candidate manifest](https://github.com/glaux-eth/glaux/blob/29d1be2c7db9e7baafe993cdbffd31a48b98e606/deploy/glaux-k1-testnet-candidate.json)

## Development

With Foundry v1.7.1, Solidity 0.8.28 installed, and Python 3.11 or later, run the checks offline.

```sh
forge fmt --check
forge build --offline
forge test --offline
FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline --out out-osaka --cache-path cache/osaka
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka
python3 scripts/check_parity.py --out out
python3 scripts/check_parity.py --out out-osaka
```

Both profiles compile for Prague. The Osaka profile executes the tests under Osaka. [`parity.lock.json`](parity.lock.json) records the source digest, compiler settings, bytecode sizes, and bytecode hashes. The Python check uses Foundry's `cast`, `eth-utils`, or PyCryptodome for Keccak-256, and with `--out` it fails if none is available. The Solidity tests check both bytecode hashes using the EVM and assert which hardfork executes them.

Report vulnerabilities through [GitHub Security Advisories](https://github.com/glaux-eth/slh-dsa-verifier/security/advisories/new) or email `glaux-eth@protonmail.com`. See [SECURITY.md](SECURITY.md).

## Attribution

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

Released under the [MIT license](LICENSE). See [NOTICE](NOTICE) for source and test data attribution.
