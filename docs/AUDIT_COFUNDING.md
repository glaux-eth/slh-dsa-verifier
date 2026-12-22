# Co-funding a shared SLH-DSA verifier audit

This brief coordinates co-funding for one independent security audit and one remediation retest of `GlauxSlhVerifier`, a standalone Solidity verifier for FIPS 205 Pure `SLH-DSA-SHA2-128s`. **The release is unaudited.**

## Why fund one review?

Wallets and protocols can share one immutable contract per compatible EVM chain, with each caller passing the public key, context, message, and signature to `verifyPure`. L2 and wallet teams can also deploy their own copy and verify its runtime code hash against the reviewed build. One public audit then covers the same bytecode across deployments without tying integrators to a single account, service, or address.

The [integration guide](INTEGRATION_GUIDE.md#integration-examples) covers direct `STATICCALL`, the optional ERC-7913 adapter, a Safe contract signer, an EIP-7702 rescue delegate, ERC-7579 validator hooks, and a Solidity fallback for a native precompile. Each integrator remains responsible for key authorization, replay protection, and transaction limits.

The [`@glaux-eth/slh-dsa-verifier@0.2.0`](../packages/npm/README.md) npm package provides the ABI, locked bytecode, and calldata helpers with zero runtime dependencies.

## Frozen scope

The review target is the frozen 127-SLOC verifier (`src/GlauxSlhVerifier.sol` and `src/ISlhDsaVerifier.sol`), pinned at [`v0.1.0`](https://github.com/glaux-eth/slh-dsa-verifier/tree/v0.1.0) (`6e7f3041a4d3f3f4678922d6614a0fb994044b42`) and byte-identical in `v0.2.0`. It has zero library dependencies, no administrator or upgrade path, a 2,058-byte runtime, zero storage slots, and calls only the SHA-256 precompile (`0x02`).

See the [canonical audit scope](../AUDIT_SCOPE.md#pinned-review-target) for the exact SLOC breakdown, source SHA-256 digests, bytecode Keccak-256 hashes, [security invariants](../AUDIT_SCOPE.md#security-invariants-to-verify), and [exclusions](../AUDIT_SCOPE.md#out-of-scope).

## Reproducible evidence

- **NIST ACVP and bytecode parity.** The [core suite](../AUDIT_SCOPE.md#test-evidence) verifies all 14 Pure ACVP samples (2 accepted, 12 rejected), rejects all 14 PreHash and 14 internal samples on `verifyPure`, and reproduces identical initcode and runtime bytecode across Prague and Osaka profiles. These samples carry no FIPS certification.
- **Differential benchmark.** [`fips205-evm-bench`][bench] agrees with an independent Python oracle across 180 vector entries (173 distinct inputs), reporting 540 executed, 687 replayed, and 393 adapter-declined rows with 0 unexplained disagreements.
- **Independent reproduction.** A [third-party run][reproduction] matched the locked runtime hash and all 140 expected verdicts, cross-checking 106 earlier benchmark cases with `@noble/post-quantum` and adding 34 context-boundary cases.

## Public deliverables and coordination

The proposed [audit engagement](../AUDIT_REQUEST.md) grants no exclusive rights:

1. Publish the audit report with the reviewed commit, methods, limitations, findings, severity, and reproduction steps.
2. Publish one remediation retest identifying the remediation commit and the outcome for each finding.
3. Keep the verifier and fixes open source under [MIT](../LICENSE) (test libraries carry separate [MIT and Apache-2.0 notices](../NOTICE)).

Coordinate co-funding in [GitHub Issue #1](https://github.com/glaux-eth/slh-dsa-verifier/issues/1). Report vulnerabilities privately under the [security policy](../SECURITY.md).

[bench]: https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/reproduction.md
[reproduction]: https://github.com/siriusthemaster/pq-measure/blob/23769305ac8707866a084b3a59a48a2cf0d2224e/slh/README.md
