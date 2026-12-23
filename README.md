# SLH-DSA verifier for the EVM

Verify post-quantum signatures on chain from wallets, smart accounts and protocols. `GlauxSlhVerifier` implements FIPS 205 Pure `SLH-DSA-SHA2-128s` (SPHINCS+) in Solidity using the SHA-256 precompile. [FIPS 205 standard](https://doi.org/10.6028/NIST.FIPS.205)

**2,058 B runtime · 127 SLOC · 0 storage slots · Identical bytecode on Prague and Osaka.** [Audit scope](AUDIT_SCOPE.md) · [Parity lock](parity.lock.json)

**Unaudited. Testnets and local tests only.** [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE) · [Ethereum Research discussion](https://ethresear.ch/t/26347)

## Choose your path

| You want to | Start here |
| --- | --- |
| Verify a signature from a Solidity contract | [Quickstart](#quickstart) |
| Add an SLH-DSA signer to an ERC-7913 account | [ERC-7913 adapter guide](docs/INTEGRATION_GUIDE.md#2-erc-7913-adapter) |
| Check signatures from a wallet or backend | [`@glaux-eth/slh-dsa-verifier@0.2.0` on npm](https://www.npmjs.com/package/@glaux-eth/slh-dsa-verifier/v/0.2.0) · [TypeScript guide](docs/INTEGRATION_GUIDE.md#3-javascript-and-typescript) |
| Experiment with delegated keys and spending limits | [Capability Fragments guide](docs/CAPABILITY_FRAGMENTS.md) |
| Look up the ABI, gas costs or signing inputs | [ABI and gas reference](docs/INTEGRATION_GUIDE.md#abi-and-signing-inputs) |
| Help fund an independent audit | [Audit co-funding brief](docs/AUDIT_COFUNDING.md) |

## Quickstart

```sh
forge install glaux-eth/slh-dsa-verifier@v0.2.0
```

Use exactly Solidity `0.8.28` and add `slh-dsa-verifier/=lib/slh-dsa-verifier/src/` to your Foundry remappings.

Pass the constructor a [testnet candidate](#testnet-deployments), or deploy the [locked build](docs/INTEGRATION_GUIDE.md#locked-build-settings) once on your test chain. The constructor checks the verifier's runtime code hash at deployment.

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

Pass the raw message and the same context the signer used, which can be empty. A signature mismatch or invalid input length returns `false`. A failed SHA-256 call or exhausted gas can revert. Treat a revert as a failed verification. For authorization, check the key against your account's policy and bind the message to the chain, account, action and nonce.

For local tests, compile the verifier with the [locked build profile](foundry.toml), import `GlauxSlhVerifier` from `slh-dsa-verifier/GlauxSlhVerifier.sol`, and deploy it once in the test setup.

```solidity
address localVerifier = address(new GlauxSlhVerifier());
Example consumer = new Example(localVerifier);
```

### JavaScript and TypeScript

```sh
npm i @glaux-eth/slh-dsa-verifier@0.2.0
```

The ESM package includes the ABI, locked bytecode, code hashes, TypeScript declarations and calldata helpers. Version `0.2.0` adds the ERC-7913 adapter ABI, calldata and return helpers, and a 52-byte signer packer. It has zero runtime dependencies. The guide shows how to check the chain and deployed bytecode before an `eth_call`. [TypeScript guide](docs/INTEGRATION_GUIDE.md#3-javascript-and-typescript) · [Package README](packages/npm/README.md)

### ERC-7913 adapter

[`src/Erc7913SlhVerifier.sol`](src/Erc7913SlhVerifier.sol) is an optional, separately deployed wrapper that calls the pinned verifier. It ships in `v0.2.0` and works with the remapping above. The `v0.1.0` tag only provides the core verifier and interface under `src/`. The adapter is unaudited and outside the [focused audit scope](AUDIT_SCOPE.md).

```solidity
import {Erc7913SlhVerifier} from "slh-dsa-verifier/Erc7913SlhVerifier.sol";
```

For OpenZeppelin `SignerERC7913`, `MultiSignerERC7913` or an ERC-7913-aware validator, register `abi.encodePacked(address(adapter), publicKey)` (20 + 32 bytes). Sign the account's 32-byte hash with an empty context. [Adapter guide](docs/INTEGRATION_GUIDE.md#2-erc-7913-adapter) · [Compatibility tests](test/Erc7913MultiSignerCompat.t.sol)

### Other examples

Use the [examples](examples/README.md) from `v0.2.0` or later. They call the frozen verifier, whose runtime is unchanged since `v0.1.0`. The examples are unaudited. The Safe and rescue examples bundled with the `v0.1.0` tag use older signing formats.

- [Safe contract signer](examples/SafeSlhSignerExample.sol) supports ERC-1271 and the legacy Safe bytes overload.
- [EIP-7702 rescue delegate](examples/Eip7702SlhDelegateExample.sol) allows a one-time native ETH sweep.
- [ERC-7579-style validator](examples/Erc7579SlhValidatorExample.sol) shows UserOperation and ERC-1271 validation hooks.
- [Native precompile caller](examples/PrecompileFallbackExample.sol) falls back to Solidity on failed or malformed responses.

## Cost

| Verification path | Cost and trade-off |
| --- | --- |
| Direct Solidity verification | One signature per call, ~832k median gas in the verifier for accepted signatures. Calldata and transaction costs are extra. |
| [STARK batch verification](https://github.com/glaux-eth/pq-stark-prover#recursive-slh-dsa-batches) | `pq-stark-prover` spreads on-chain proof verification across multiple signatures and requires off-chain proving. |

The raw-signature Solidity path exceeds both ERC-7562 canonical mempool limits for ERC-4337 UserOperations. [Gas and calldata guide](docs/INTEGRATION_GUIDE.md#calldata-and-gas)

## Specifications

| Property | Value |
| --- | --- |
| Parameter set | SLH-DSA-SHA2-128s |
| Standard | [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205), Algorithm 24 (Pure) and Algorithm 20 (internal verification) |
| Function | `verifyPure(bytes,bytes,bytes,bytes)`, selector `0x3187b2d4` |
| Public key | 32 bytes |
| Signature | 7,856 bytes |
| Context | 0 to 255 bytes |
| Runtime bytecode | 2,058 bytes |
| Build parity | Prague and Osaka profiles produce byte-identical initcode and runtime. Both compile for Prague. |
| [NIST ACVP Pure samples](test/GlauxSlhVerifier.t.sol) | 14/14 expected verdicts (2 accepted, 12 rejected). These samples carry no FIPS certification. |
| Differential vectors | The Solidity verifier and a Python oracle agree on all 180 entries, including NIST ACVP samples and negative cases. [Benchmark report][benchmark] |
| Verifier-frame gas | 758,525–880,420 for accepted signatures (median 831,665). The maximum observed across full verifications was 1,148,620 gas on both Prague and Osaka. [Benchmark report][benchmark] |
| Storage | 0 slots |
| Precompiles | SHA-256 (`0x02`) only |

## SLH-DSA Capability Fragments

Capability Fragments let many delegated keys sign under one class public key, with no on-chain registration per key. The [experimental policy executor](examples/fragments/SlhFragmentPolicyExecutor.sol) uses the unmodified verifier. Each fragment has its own nonce and revocation bit, while the class shares a native ETH per-call cap and period budget.

| [Fragment tests](test/fragments/SlhCapabilityFragments.t.sol) | Prague (warm) | Osaka (isolated, cold) |
| --- | ---: | ---: |
| Standalone extraction (`fragmentOf`) | 5,775 gas | 8,275 gas |
| First spend (`executeFragment`) | 946,291 gas | 955,291 gas |
| Full fragment suite | 21/21 passed | 21/21 passed |

Both gas measurements use vector A (`j=5`) and exclude transaction intrinsic gas and calldata fees. The first spend already includes extraction.

**Research and testnet only.** Fixed (tumbling) windows allow spending up to twice the period budget across a boundary. The duress freeze provides no coercion resistance. [Use cases and trade-offs](docs/CAPABILITY_FRAGMENTS.md#use-cases--honest-trade-offs) · [Reproduction commands](docs/CAPABILITY_FRAGMENTS.md#exact-reproduction-commands)

## Audit Scope

The [focused audit scope](AUDIT_SCOPE.md) covers only the frozen standalone [`src/GlauxSlhVerifier.sol`](src/GlauxSlhVerifier.sol) (2,058 B runtime, 120 SLOC) and [`src/ISlhDsaVerifier.sol`](src/ISlhDsaVerifier.sol) (7 SLOC). The optional ERC-7913 adapter, its codehash helper, the npm package, examples and fragment experiments are outside scope.

The project seeks co-funding for one independent audit and one remediation retest. [Audit co-funding brief](docs/AUDIT_COFUNDING.md) · [Audit request](AUDIT_REQUEST.md)

## Testnet deployments

The deterministic candidate address is `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9`. These deployments are for testing only (`canonical: false`). Check the chain ID and runtime code hash before use. [Check commands](docs/INTEGRATION_GUIDE.md#check-the-deployment)

| Network | Chain ID | Deployment record |
| --- | ---: | --- |
| Arbitrum Sepolia | 421614 | [Parity lock](parity.lock.json) |
| Base Sepolia | 84532 | [Parity lock](parity.lock.json) |
| Ethereum Sepolia | 11155111 | [Parity lock](parity.lock.json) |
| OP Sepolia | 11155420 | [Parity lock](parity.lock.json) |

## Development

Run the core checks offline with Foundry v1.7.1, Solidity 0.8.28, Python 3.11 or later and Node.js. The Python script uses Node.js to compare the exported testnet chain IDs with the lock. Both parity checks reject missing, extra or duplicate IDs.

```sh
forge fmt --check
forge build --offline
forge test --offline
FOUNDRY_CONFIG=foundry.osaka.toml forge build --offline --out out-osaka --cache-path cache/osaka
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka
python3 scripts/check_parity.py --out out
python3 scripts/check_parity.py --out out-osaka
```

Both profiles compile for Prague. The Osaka profile executes the tests under Osaka. [`parity.lock.json`](parity.lock.json) records the source digest, compiler settings, bytecode sizes, and bytecode hashes. The Python check uses Foundry's `cast`, `eth-utils`, or PyCryptodome for Keccak-256, and with `--out` it fails if none is available.

The root profiles skip fragment tests that need vector files. Use the [fragment reproduction commands](docs/CAPABILITY_FRAGMENTS.md#exact-reproduction-commands) to run the full fragment suite.

Check the npm package against the parity lock and run its calldata tests with Node.js.

```sh
node packages/npm/scripts/check-package.mjs
node --test packages/npm/test/calldata.test.mjs
```

Report vulnerabilities through [GitHub Security Advisories](https://github.com/glaux-eth/slh-dsa-verifier/security/advisories/new) or email `glaux-eth@protonmail.com`. See [SECURITY.md](SECURITY.md).

## Related projects

- [`glaux`](https://github.com/glaux-eth/glaux) is the reference smart account and the source of the standalone verifier. [Source and commit pin](parity.lock.json)
- [`leansphincs-verifier`](https://github.com/glaux-eth/leansphincs-verifier) provides a standalone EVM verifier for `leanSPHINCS-160` signatures.
- [`pq-stark-prover`](https://github.com/glaux-eth/pq-stark-prover) provides off-chain proving and EVM verification for batches of SLH-DSA signatures.
- [`fips205-evm-bench`](https://github.com/glaux-eth/fips205-evm-bench) provides conformance and transport benchmarks.
- [`glaux-eth/.github`](https://github.com/glaux-eth/.github) contains the organization profile and security policy.

## Attribution

Written by Samuele Martinalli ([@bernalli](https://github.com/bernalli)).

AI tools assisted with implementation and review.

Released under the [MIT license](LICENSE). See [NOTICE](NOTICE) for source and test data attribution.

[benchmark]: https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/reproduction.md
