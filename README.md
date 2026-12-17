# SLH-DSA verifier

`GlauxSlhVerifier` verifies Pure SLH-DSA-SHA2-128s signatures on the EVM. The standalone Foundry package uses only the EVM SHA-256 precompile at runtime. The verifier is unaudited. See the [Ethereum Research discussion](https://ethresear.ch/t/26347) for background.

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

## Specifications

| Property | Value |
| --- | --- |
| Parameter set | SLH-DSA-SHA2-128s |
| Standard | [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205), Algorithm 24 (Pure) and Algorithm 20 (internal verification) |
| Public key | 32 bytes |
| Signature | 7,856 bytes |
| Context | 0 to 255 bytes |
| Runtime bytecode | 2,058 bytes |
| Verification gas | 763k–900k in the [Glaux v0.4.0 measurements](https://github.com/glaux-eth/glaux/releases/tag/v0.4.0) |
| Benchmark verification gas | Approximately 758k–880k for accepted signatures (median 831,665), with a worst-case full verification of 1,148,620 gas on both Prague and Osaka. [fips205-evm-bench `063fc5d`](https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/reproduction.md) |
| Storage | 0 slots |
| Precompiles | SHA-256 (`0x02`) only |

## Audit Scope

The [focused audit scope](AUDIT_SCOPE.md) covers a 2,058 B runtime with zero storage slots and only the SHA-256 precompile (`0x02`). It covers 120 SLOC in `GlauxSlhVerifier.sol` and 7 SLOC in `ISlhDsaVerifier.sol`.

See the [Lot A audit request](AUDIT_REQUEST.md) for the pinned release, review priorities, and reporting requirements.
The [audit co-funding brief](docs/AUDIT_COFUNDING.md) summarizes the evidence, public deliverables, and how to participate.

## Cross-Ecosystem Integration Examples

The [developer integration guide](docs/INTEGRATION.md) covers signing inputs, ABI calls, gas budgeting, and account security.
The [capability fragments guide](docs/CAPABILITY_FRAGMENTS.md) covers experimental spending limits, duress handling, and gas measurements.

See the [integration examples](examples/README.md) for a Safe contract signer, an EIP-7702 rescue delegate, an ERC-7579-style validator, and a native-precompile caller with a Solidity fallback.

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
