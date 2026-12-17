# Co-funding a shared SLH-DSA verifier audit

We seek co-funding for an independent audit and one remediation retest of
`GlauxSlhVerifier`, a Solidity implementation of FIPS 205 Pure
`SLH-DSA-SHA2-128s` signature verification. **The release is unaudited.**

## Why fund one review?

Wallets and protocols can share one immutable contract per compatible
EVM chain. Each caller supplies the key, context, message and signature
to `verifyPure`. L2 and wallet teams can also deploy their own copy and
match its runtime hash to the reviewed build. One public audit then
applies to the same code across deployments, without tying integrators
to a particular account, service or address.

The [integration guide](INTEGRATION.md) shows a Safe contract signer,
an EIP-7702 rescue delegate, ERC-7579 validator hooks and a Solidity
fallback for a native precompile. Stealth address and recovery flows
can use the same call. Each integration remains responsible for key
authorization, replay protection and transaction limits.

The standalone [`@glaux-eth/slh-dsa-verifier`](../packages/npm/README.md)
JS/TS package provides the ABI, bytecode and calldata helpers with
zero runtime dependencies.

## Frozen scope

The [`v0.1.0` release](https://github.com/glaux-eth/slh-dsa-verifier/tree/v0.1.0)
pins commit `6e7f3041a4d3f3f4678922d6614a0fb994044b42`.

| Solidity source | SLOC |
| --- | ---: |
| [`src/GlauxSlhVerifier.sol`](../src/GlauxSlhVerifier.sol) | 120 |
| [`src/ISlhDsaVerifier.sol`](../src/ISlhDsaVerifier.sol) | 7 |
| **Total excluding blank and comment-only lines** | **127** |

The verifier has **zero library dependencies**, no administrator and
no upgrade mechanism. Its **2,058-byte runtime** uses **0 storage slots**
and calls only the standard SHA-256 precompile at `0x02`.

The [review](../AUDIT_SCOPE.md) covers FIPS 205 Algorithms 24 and 20,
context separation, rejection behavior, inline assembly memory safety
and checks on SHA-256 return data. Signing, custody, account logic,
transport, native precompiles, examples, tests and JS/TS are outside scope.

## Reproducible evidence

- **NIST ACVP.** The [core tests](../test/GlauxSlhVerifier.t.sol) check
  all 14 Pure verification samples (2 accepted, 12 rejected). The Pure
  entry point rejects all 14 PreHash and 14 internal samples. The internal
  harness accepts the two positive cases in each of those domains.
  These [samples](../test/vectors/acvp/MANIFEST.json) carry no FIPS certification.
- **Differential tests.** In [`fips205-evm-bench`][bench], Solidity and
  an independent Python implementation agree on 180 vector entries
  (173 distinct inputs). The suite models the Arc precompile ABI locally.
  Across all adapters it reports 540 executed, 687 replayed and 393
  declined rows, with 0 unexplained disagreements.
- **Independent reproduction.** A [third-party run][reproduction] matched
  the locked runtime hash and all 140 expected verdicts. It cross-checked
  106 earlier benchmark cases with `@noble/post-quantum` and added 34
  context-boundary cases derived from signatures made with that library.
- **Bytecode parity.** Both Foundry profiles (Prague and Osaka) compile for Prague with Solidity
  `0.8.28` and produce byte-identical initcode and runtime. The
  [offline checks](../README.md#development) execute tests on Prague
  and Osaka and compare both builds with the [parity lock](../parity.lock.json).

## Public deliverables and coordination

The proposed [engagement](../AUDIT_REQUEST.md) grants no exclusive rights.

1. Publish the audit report with the reviewed commit, methods, limitations,
   findings, severity and reproduction steps.
2. Publish one retest identifying the remediation commit and the outcome
   for each finding.
3. Keep the verifier and fixes open source under [MIT](../LICENSE).
   The test library carries separate [MIT and Apache-2.0 notices](../NOTICE).

Coordinate co-funding through [GitHub Issue #1](https://github.com/glaux-eth/slh-dsa-verifier/issues/1).
Report vulnerabilities privately under the [security policy](../SECURITY.md).

[bench]: https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/reproduction.md
[reproduction]: https://github.com/siriusthemaster/pq-measure/blob/23769305ac8707866a084b3a59a48a2cf0d2224e/slh/README.md
