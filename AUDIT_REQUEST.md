# Standalone verifier audit request

I am seeking an independent security audit of the standalone EVM verifier for Pure `SLH-DSA-SHA2-128s`. The review target is the verifier in the [`v0.1.0` tag](https://github.com/glaux-eth/slh-dsa-verifier/tree/v0.1.0) at commit `6e7f3041a4d3f3f4678922d6614a0fb994044b42`. The release is unaudited.

## Scope

| File or directory | Scope | SLOC |
| --- | --- | ---: |
| [`src/GlauxSlhVerifier.sol`](src/GlauxSlhVerifier.sol) | Verifier implementation | 120 |
| [`src/ISlhDsaVerifier.sol`](src/ISlhDsaVerifier.sol) | Public interface | 7 |
| **Total in scope** | | **127** |
| [`examples/`](examples/README.md) | Out of scope. Integration examples. | — |
| [`test/`](test/GlauxSlhVerifier.t.sol) | Out of scope. Tests and vectors are available as review evidence. | — |

The locked runtime is **2,058 B**, uses **0 storage slots**, and calls only the **SHA-256 precompile at `0x02`**. The build settings and artifact hashes are recorded in the parity lock. Key generation, signing, key custody, account authorization, and transaction transport are outside this audit scope. [Audit scope](AUDIT_SCOPE.md) · [Parity lock](parity.lock.json)

Both verifier source SHA-256 values and the build configurations match the earlier parity baseline `282ea6d` and remain identical across subsequent documentation and integration example changes. The current parity lock records both source hashes and includes the ACVP manifest and derived integration fixture. [Pinned review target](AUDIT_SCOPE.md#pinned-review-target)

## Security properties to verify

1. **FIPS 205 algorithm fidelity.** Verify that the Pure entry point and the SHA2-128s implementation follow Algorithms 24 and 20, including digest and index derivation, FORS reconstruction, WOTS+ chains, XMSS authentication paths, and the final public-key root comparison. [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)
2. **Inline assembly and precompile boundaries.** Review calldata offsets, memory ranges, in-place writes, and truncation in the hash inputs. Confirm that every SHA-256 `STATICCALL` targets `0x02` and requires success and exactly 32 bytes of return data.
3. **Pure domain and context handling.** Verify that the public entry point constructs `0x00 || uint8(ctxlen) || ctx || m` for `ctxlen <= 255` and rejects longer contexts before narrowing the length. Verify separation from HashSLH-DSA and the opaque internal message format.
4. **Fail-closed return-word canonicality.** Verify that every successful ABI response is exactly one 32-byte word containing `0` or `1`, and that `1` requires successful signature verification. Check that wrong input lengths and signature mismatches produce `0`, while ABI decoding errors, failed or malformed precompile responses, and out-of-gas execution cannot yield an accepting verdict.
5. **Prague and Osaka bytecode parity.** Reproduce the locked initcode and runtime hashes under both Foundry profiles. Both compile for Prague. Compare verification verdicts while executing on Prague and Osaka, and confirm the verifier has no storage accesses. [Prague configuration](foundry.toml) · [Osaka configuration](foundry.osaka.toml)

## Review evidence

The companion benchmark covers 180 vector entries (173 content-distinct inputs). It reports 540 executed rows, 687 replayed rows, 393 adapter-declined rows, and 0 unexplained disagreements. These results provide conformance evidence. [glaux-eth/fips205-evm-bench](https://github.com/glaux-eth/fips205-evm-bench) · [Pinned benchmark report](https://github.com/glaux-eth/fips205-evm-bench/blob/063fc5d2f076c235aee2cda9a4e82915bf6fcd78/reports/reproduction.md)

The reference smart-account repository is available as optional context for broader wallet and module reviews. This engagement covers only the standalone verifier (`src/GlauxSlhVerifier.sol` and `src/ISlhDsaVerifier.sol`). [glaux-eth/glaux](https://github.com/glaux-eth/glaux)

## Deliverables and contact

The engagement must include a public audit report and one remediation retest. The report should identify the reviewed commit, methods, findings with severity and reproduction details, and review limitations. The retest should identify the remediation commit and record the disposition of each finding. Coordinate publication and disclose findings privately during the review. [Security policy](SECURITY.md)

See the [audit co-funding brief](docs/AUDIT_COFUNDING.md) to coordinate support for the review and retest.

Send audit inquiries to [glaux-eth@protonmail.com](mailto:glaux-eth@protonmail.com).

Maintainer: [@bernalli](https://github.com/bernalli)
