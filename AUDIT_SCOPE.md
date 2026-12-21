# Focused Verifier Audit Scope

This scope defines the review target for [issue #1](https://github.com/glaux-eth/slh-dsa-verifier/issues/1). It covers the standalone Pure SLH-DSA-SHA2-128s verifier. The verifier is unaudited. The ACVP sample results provide conformance evidence and carry no FIPS certification.

## Pinned review target

This audit scope freezes the standalone 2,058 B runtime of [`src/GlauxSlhVerifier.sol`](src/GlauxSlhVerifier.sol). Only the two files below are in scope. [`src/Erc7913SlhVerifier.sol`](src/Erc7913SlhVerifier.sol) is an optional thin wrapper that calls the pinned verifier. The adapter and its [codehash helper](src/VerifierCodehash.sol) are outside this audit scope and add no bytes to the standalone runtime.

The verifier sources and build configurations are pinned at the [`v0.1.0` tag](https://github.com/glaux-eth/slh-dsa-verifier/tree/v0.1.0), commit `6e7f3041a4d3f3f4678922d6614a0fb994044b42`. The two source SHA-256 values below are identical at the earlier parity baseline `282ea6d`, at the release tag, and across the subsequent documentation and integration example changes. SLOC counts exclude blank lines and comment-only lines.

| File | SLOC | SHA-256 |
| --- | ---: | --- |
| [`src/GlauxSlhVerifier.sol`](src/GlauxSlhVerifier.sol) | 120 | `671e2814d75c0f1e943a1473a84f9bd9f3cb60e45e8cb1db9849b1ea24cba357` |
| [`src/ISlhDsaVerifier.sol`](src/ISlhDsaVerifier.sol) | 7 | `c1ed988f4bec2f718f8557534236c78e2b258fcfed2764e6950cc4b96386eac8` |

Both Foundry configurations use `solc 0.8.28+commit.7893614a`, target `prague`, enable the optimizer with `10,000` runs, set `viaIR = false`, and set `bytecode_hash = "none"`. The Osaka configuration changes the execution hardfork and keeps the Prague compiler target. [Prague configuration](foundry.toml) · [Osaka configuration](foundry.osaka.toml)

| Artifact | Size | Keccak-256 |
| --- | ---: | --- |
| Runtime bytecode | 2,058 B | `0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039` |
| Initcode | 2,086 B | `0x5dd33a37df505e72331e54c5802107c09b5c865840d23e89fcf3ec75cd8b228c` |

[`parity.lock.json`](parity.lock.json) records these artifacts and the Arbitrum, Base, Ethereum and OP Sepolia deployments at `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9`. All four deployments are marked `canonical: false` and are for testing only. [Glaux Tier 1 candidate manifest](https://github.com/glaux-eth/glaux/blob/29d1be2c7db9e7baafe993cdbffd31a48b98e606/deploy/glaux-k1-testnet-candidate.json)

## Security invariants to verify

- **Algorithm 24 and contexts.** The Pure verification entry point encodes `M' = 0x00 || uint8(ctx.length) || ctx || m` for context lengths `0..255` and passes it to the internal verifier. Review domain separation from HashSLH-DSA and the opaque internal message interface. [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)
- **Algorithm 20 correctness.** Review the SHA2-128s parameterization, message digest and index derivation, FORS reconstruction, WOTS+ chains, XMSS paths, compressed addresses, truncation, and final comparison against `PK.root`. [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)
- **Rejection and failure behavior.** ABI-decoded inputs with a key length other than 32 bytes, a signature length other than 7,856 bytes, or a context longer than 255 bytes return `false`. A signature mismatch returns `false`. Malformed ABI encoding can revert before verification. A failed or short SHA-256 result or out-of-gas execution yields no verdict.
- **Assembly and precompile safety.** Review calldata offsets, the 4,096-byte allocation and disjoint node buffer, and every in-place write and truncation in the hash inputs. SHA-256 at `0x02` is the only external call target. Each `STATICCALL` requires success and exactly 32 bytes of return data.
- **Statelessness and parity.** The verifier uses zero storage slots and performs zero storage writes. Both build profiles must produce the locked initcode and runtime bytecode and the same verification verdicts under Prague and Osaka execution.

## Test evidence

- The core Foundry suite checks all 14 cases in the NIST ACVP Pure signature-verification group, including two accepted cases. It accepts both positive cases from each of the PreHash and internal groups through the internal harness with their respective encoded messages, and rejects all 14 cases from each group through the Pure entry point. The [vector manifest](test/vectors/acvp/MANIFEST.json) records the source and digests.
- The suite checks wrong key, signature and context lengths, the 255-byte context boundary, single-bit changes in the key, context, message and signature, SHA-256 failure and short returns, and a gas-limited call. Targeted mutations cover FORS, the hypertree, the final signature byte and `PK.root`. Fuzzing samples bit positions across the entire signature and public key. [Core tests](test/GlauxSlhVerifier.t.sol)
- The Solidity tests check the artifact sizes and hashes and probe the execution hardfork. The Python script checks both source digests, the compiler configuration, the artifacts, and every ACVP JSON and TOML file. The lock pins the manifest and the derived integration fixture directly. The manifest supplies the digests for the published vector JSON files. [Offline commands](README.md#development) · [Parity script](scripts/check_parity.py)

## Out of scope

Key generation, signing, key custody and rotation, caller authorization and replay protection, account implementations and transaction transport, native SLH-DSA precompile implementations, the optional ERC-7913 adapter ([`src/Erc7913SlhVerifier.sol`](src/Erc7913SlhVerifier.sol)) and [codehash helper](src/VerifierCodehash.sol), and the integration snippets under [`examples/`](examples/README.md) are outside this review scope.
