# SLH-DSA verifier for the EVM

Wallets, smart accounts, and protocols can verify post-quantum signatures on chain with `GlauxSlhVerifier`. It implements FIPS 205 Pure `SLH-DSA-SHA2-128s` (`SPHINCS+`) using the SHA-256 precompile. [FIPS 205 standard](https://doi.org/10.6028/NIST.FIPS.205)

**2,058 B runtime · 127 SLOC · 0 storage slots · Prague == Osaka bytecode parity.** [Audit scope](AUDIT_SCOPE.md) · [Parity lock](parity.lock.json)

**Unaudited. Use for testing only.** [Security policy](SECURITY.md) · [MIT license](LICENSE) · [Ethereum Research discussion](https://ethresear.ch/t/26347)

| Verification path | Cost and trade-off |
| --- | --- |
| [Direct Solidity verification](#quickstart) | One signature per call, ~832k median gas (831,665 in the verifier for accepted signatures). Calldata and transaction costs are extra. |
| [STARK batch verification](https://github.com/glaux-eth/pq-stark-prover#recursive-slh-dsa-batches) | `pq-stark-prover` spreads on-chain proof verification across multiple signatures and requires off-chain proving. |

**180 differential vectors** include NIST ACVP samples and negative cases. The Solidity verifier and Python oracle agree on all entries. [Benchmark report][benchmark]

The raw-signature Solidity path exceeds both ERC-7562 canonical mempool limits for ERC-4337 UserOperations. [Gas and calldata guide](docs/INTEGRATION.md#calldata-and-gas)

- **ERC-7913 adapter.** `IERC7913SignatureVerifier` for OpenZeppelin `AccountERC7913`-style accounts, `MultiSignerERC7913`, and compatible ERC-7579 validators. [Adapter source](examples/Erc7913SlhVerifier.sol) · [How to integrate](#erc-7913-adapter)
- **SLH-DSA Capability Fragments.** Experiment with delegated keys under one class public key without individual on-chain enrollment. Standalone `fragmentOf` costs 5,775 gas on Prague and 8,275 gas on isolated Osaka in the documented fixture. [Capability Fragments guide](docs/CAPABILITY_FRAGMENTS.md)
- **JavaScript and TypeScript.** The standalone `@glaux-eth/slh-dsa-verifier` package (`0.1.0`) is published on npm with locked bytecode and calldata helpers. [Package quickstart](#javascript-and-typescript) · [npm package](https://www.npmjs.com/package/@glaux-eth/slh-dsa-verifier)
- **Audit co-funding.** Help fund an independent audit and one remediation retest of the shared verifier. [Audit co-funding brief](docs/AUDIT_COFUNDING.md)

## Install

### Quickstart

```sh
forge install glaux-eth/slh-dsa-verifier@v0.1.0
```

Use exactly Solidity `0.8.28` and add `slh-dsa-verifier/=lib/slh-dsa-verifier/src/` to your Foundry remappings.

Point consumers on the same chain at one shared, immutable verifier deployment. Pin its exact `EXTCODEHASH` with Solidity's `address.codehash` and store the verified address as an immutable. Use a matching [testnet candidate](#testnet-deployments) or deploy the locked build once on your test chain. [Parity lock](parity.lock.json) · [Locked build settings](docs/INTEGRATION.md#install-and-deploy)

```solidity
// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhDsaVerifier} from "slh-dsa-verifier/ISlhDsaVerifier.sol";

contract Example {
    bytes32 private constant VERIFIER_CODEHASH =
        0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;
    ISlhDsaVerifier public immutable verifier;

    constructor(address sharedVerifier) {
        require(sharedVerifier.codehash == VERIFIER_CODEHASH, "unexpected verifier runtime");
        verifier = ISlhDsaVerifier(sharedVerifier);
    }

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

For local tests, compile the verifier with the [locked build profile](foundry.toml). Import `GlauxSlhVerifier` from `slh-dsa-verifier/GlauxSlhVerifier.sol` and deploy it once in the test setup. Pass that address to each consumer.

```solidity
address localVerifier = address(new GlauxSlhVerifier());
Example consumer = new Example(localVerifier);
```

### JavaScript and TypeScript

`@glaux-eth/slh-dsa-verifier` version `0.1.0` is published on npm. Install it in your JavaScript project. [npm package](https://www.npmjs.com/package/@glaux-eth/slh-dsa-verifier) · [Package manifest](packages/npm/package.json)

```sh
npm install @glaux-eth/slh-dsa-verifier
```

The standalone ESM package includes the ABI, deployment and runtime bytecode, code hashes, TypeScript declarations, and calldata helpers with zero runtime dependencies. The example checks the chain ID and runtime before calling `encodeVerifyPureCalldata(publicKey, context, message, signature)`. [`eth_call` example](packages/npm/README.md#encode-an-eth_call)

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
| Verifier-frame gas | 758,525–880,420 for accepted signatures (median 831,665). The maximum observed across full verifications was 1,148,620 gas on both Prague and Osaka. [Pinned benchmark report][benchmark] |
| Storage | 0 slots |
| Precompiles | SHA-256 (`0x02`) only |

## Audit Scope

The [focused audit scope](AUDIT_SCOPE.md) covers only the frozen verifier and interface, with 120 SLOC in [`GlauxSlhVerifier.sol`](src/GlauxSlhVerifier.sol) and 7 SLOC in [`ISlhDsaVerifier.sol`](src/ISlhDsaVerifier.sol). The npm package, examples and fragment experiments are outside scope.

The audit request lists the pinned release, review priorities, and reporting requirements. The co-funding brief summarizes the conformance evidence, independent reproduction, and proposed public reports. [Audit request](AUDIT_REQUEST.md) · [Audit co-funding brief](docs/AUDIT_COFUNDING.md) · [Audit scope](AUDIT_SCOPE.md)

## Cross-Ecosystem Integration Examples

The [developer integration guide](docs/INTEGRATION.md) covers signing inputs, ABI calls, gas budgeting and account security. Use the [unaudited examples](examples/README.md) on `main` for testing alongside the frozen `v0.1.0` verifier.

### ERC-7913 adapter

`Erc7913SlhVerifier` implements `IERC7913SignatureVerifier`. Use it in `AccountERC7913`-style accounts built with OpenZeppelin `SignerERC7913` or `MultiSignerERC7913`, or in ERC-7579 validators that accept ERC-7913 signers. [Adapter source](examples/Erc7913SlhVerifier.sol) · [OpenZeppelin signers](https://docs.openzeppelin.com/contracts/5.x/api/utils/cryptography) · [ERC-7579 signature validator](https://docs.openzeppelin.com/community-contracts/api/account#ERC7579Signature)

Deploy the adapter with the shared verifier address, the locked runtime hash as `expectedCodehash`, and `address(0)` for `precompile` to use the Solidity path. The adapter rechecks the runtime hash before verification. Encode the signer as `adapterAddress || publicKey` (20 + 32 bytes). Use a dedicated key to sign the caller's domain-separated 32-byte hash in Pure mode with an empty context. [Example setup](examples/README.md)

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

- `glaux` is the reference smart account and the source of the standalone verifier. [Glaux smart account](https://github.com/glaux-eth/glaux) · [Source and commit pin](parity.lock.json)
- `pq-stark-prover` provides off-chain proving and EVM verification for batches of SLH-DSA signatures. [STARK prover and batch verifier](https://github.com/glaux-eth/pq-stark-prover)
- `fips205-evm-bench` provides conformance and transport benchmarks. [Benchmark suite](https://github.com/glaux-eth/fips205-evm-bench)
- `glaux-eth/.github` contains the organization profile and security policy. [Organization profile repository](https://github.com/glaux-eth/.github)

## Testnet deployments

The deterministic candidate address is `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9`. These deployments are for testing only (`canonical: false`). Check the chain ID and runtime code hash before use.

| Network | Chain ID | Deployment record |
| --- | ---: | --- |
| Arbitrum Sepolia | 421614 | [Parity lock](parity.lock.json) |
| Base Sepolia | 84532 | [Parity lock](parity.lock.json) |
| Ethereum Sepolia | 11155111 | [Parity lock](parity.lock.json) |
| OP Sepolia | 11155420 | [Upstream candidate manifest](https://github.com/glaux-eth/glaux/blob/29d1be2c7db9e7baafe993cdbffd31a48b98e606/deploy/glaux-k1-testnet-candidate.json) |

## Development

With Foundry v1.7.1, Solidity 0.8.28 installed, and Python 3.11 or later, run the core checks offline.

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

Use the dedicated fragment profiles to run the full suite with access to the fixtures. [Fragment reproduction commands](docs/CAPABILITY_FRAGMENTS.md#exact-reproduction-commands)

Check the npm package against the parity lock and run its calldata tests with Node.js.

```sh
node packages/npm/scripts/check-package.mjs
node --test packages/npm/test/calldata.test.mjs
```

Report vulnerabilities through [GitHub Security Advisories](https://github.com/glaux-eth/slh-dsa-verifier/security/advisories/new) or email `glaux-eth@protonmail.com`. See [SECURITY.md](SECURITY.md).

## Attribution

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

AI tools assisted with implementation and review.

Released under the [MIT license](LICENSE). See [NOTICE](NOTICE) for source and test data attribution.

[benchmark]: https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/reproduction.md
