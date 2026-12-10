# SLH-DSA verifier

`GlauxSlhVerifier` verifies Pure SLH-DSA-SHA2-128s signatures on the EVM. It is a standalone Foundry package with zero runtime dependencies. The source and bytecode match [Glaux at `90db430`](https://github.com/glaux-eth/glaux/tree/90db430). See the [Ethereum Research discussion](https://ethresear.ch/t/26347) for background.

## Install

```sh
forge install glaux-eth/slh-dsa-verifier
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
| Storage | 0 slots |
| Precompiles | SHA-256 (`0x02`) only |

## Testnet deployments

The deterministic address `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` is recorded on the following testnets. Each deployment is for testing only (`canonical: false`). The verifier is unaudited. Do not use it for real funds.

| Network | Chain ID |
| --- | ---: |
| Arbitrum Sepolia | 421614 |
| Base Sepolia | 84532 |
| Ethereum Sepolia | 11155111 |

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

Released under the [MIT license](LICENSE). See [NOTICE](NOTICE) for source and test data attribution.
