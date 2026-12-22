# Standalone verifier audit request

This request seeks an independent security audit and one remediation retest of the standalone EVM verifier for FIPS 205 Pure `SLH-DSA-SHA2-128s`. The contract is unaudited.

## Engagement target

The engagement covers only the frozen 127-SLOC verifier (`src/GlauxSlhVerifier.sol` and `src/ISlhDsaVerifier.sol`, 2,058 B stateless runtime, SHA-256 `0x02` precompile only), pinned at [`v0.1.0`](https://github.com/glaux-eth/slh-dsa-verifier/tree/v0.1.0) (`6e7f3041a4d3f3f4678922d6614a0fb994044b42`) and unchanged in `v0.2.0`.

- **Canonical scope table, source/artifact hashes, and compiler settings:** [Pinned review target](AUDIT_SCOPE.md#pinned-review-target) · [Parity lock](parity.lock.json)
- **Required security properties to verify:** [Security invariants](AUDIT_SCOPE.md#security-invariants-to-verify)
- **Explicit exclusions** (ERC-7913 adapter, codehash helper, npm package, examples, tests, key custody, transport): [Out of scope](AUDIT_SCOPE.md#out-of-scope)

## Review evidence and context

- **Unit, ACVP, and parity suites:** See [Test evidence](AUDIT_SCOPE.md#test-evidence) and [offline checks](README.md#development).
- **Differential benchmark suite:** [`glaux-eth/fips205-evm-bench`](https://github.com/glaux-eth/fips205-evm-bench) cross-checks the Solidity verifier against an independent Python oracle across 180 vector entries (173 content-distinct inputs), reporting 540 executed, 687 replayed, and 393 adapter-declined rows with 0 unexplained disagreements. [Pinned benchmark report](https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/reproduction.md)
- **Reference smart account (optional context only):** [`glaux-eth/glaux`](https://github.com/glaux-eth/glaux) is available for background on wallet integration; it is outside this engagement.

## Deliverables and contact

1. **Public audit report** identifying the reviewed commit, methods, findings with severity and reproduction steps, and review limitations.
2. **One public remediation retest** identifying the remediation commit and recording the disposition of each finding.
3. **Private disclosure during review** with coordinated publication under the [security policy](SECURITY.md).

See the [audit co-funding brief](docs/AUDIT_COFUNDING.md) to coordinate shared funding.

Send audit proposals or inquiries to [glaux-eth@protonmail.com](mailto:glaux-eth@protonmail.com).

Maintainer: [@bernalli](https://github.com/bernalli)
