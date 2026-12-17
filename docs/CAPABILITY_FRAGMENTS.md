# SLH-DSA Capability Fragments on the EVM

## Overview & Key Properties

SLH-DSA capability fragments carry a verifiable policy class or duress signal in a FIPS 205 `SLH-DSA-SHA2-128s` signature. This SPHINCS+-based construction lets an EVM account experiment with duress (panic mode), session-key and agent spending limits, and zero-enrollment policy verification. The signer deterministically searches keyed `R = PRF_msg` candidates. The executor extracts the fragment with `fragmentOf` in **5,775 gas** in the measured fixture and verifies the signature through `GlauxSlhVerifier.sol` as shipped. [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [Policy executor](../examples/fragments/SlhFragmentPolicyExecutor.sol) · [Gas test](../test/fragments/SlhCapabilityFragments.t.sol#L437)

A fragment is one XMSS subtree at a fixed SLH-DSA hypertree layer `j`. Its ID is the high `54 − 9j` bits of the `idx_tree` output from `H_msg`. The executor pins one class public key and one layer. The issuer certifies each fragment's subtree root off chain using the parent WOTS+ leaf. The fragment signing key holder assembles `R`, the FORS signature, and the lower XMSS signatures with the certified upper authentication chain. The executor applies its configured policy to the verified class member and uses the fragment ID to check the nonce, revocation status, and duress commitment. [Reference signer](../scripts/fragments/slh_fragments.py#L544) · [Policy executor](../examples/fragments/SlhFragmentPolicyExecutor.sol#L116)

Zero on-chain enrollment means deploying one policy configuration per class and accepting valid fragment signatures without registering each fragment or making an enrollment transaction. Issuance still happens off chain, and the executor tracks per-fragment nonces and revocation bits. Every fragment in the class shares the same native ETH per-call cap and period budget. [Policy executor](../examples/fragments/SlhFragmentPolicyExecutor.sol#L85)

### Signed request and verifier ABI

The fragment signer signs the raw request encoding below using the Pure SLH-DSA context `glaux.slh-capability-fragment.v1`. The executor passes the context separately to the verifier, which applies the FIPS 205 Pure framing. The chain ID and executor address bind the signature to the deployment. [Request encoding](../examples/fragments/SlhFragmentPolicyExecutor.sol#L213) · [Verifier integration guide](INTEGRATION.md#abi-and-signing-inputs)

```solidity
abi.encodePacked(chainId, executor, nonce, to, value, tag, data)
```

| Field | Solidity type |
| --- | --- |
| `chainId`, `value` | `uint256` |
| `executor`, `to` | `address` |
| `nonce` | `uint64` |
| `tag` | `bytes32` |
| `data` | `bytes` |

The verifier entry point is `verifyPure(bytes,bytes,bytes,bytes)` with selector `0x3187b2d4`. Pass the class public key (`PK.seed || PK.root`), context, encoded request, and raw signature in that order. `fragmentOf` derives a candidate ID from the signature randomizer, public key, and framed message. Treat the ID as authenticated only after `verifyPure` succeeds. [Verifier interface](../src/ISlhDsaVerifier.sol) · [Fragment extraction](../examples/fragments/SlhFragmentPolicyExecutor.sol#L223)

## Verified Measurements (Prague & Osaka)

The fragment suite runs the same Prague-targeted verifier bytecode on both EVM hardforks. `FragmentGasProbe` measures caller-side execution gas around each call in a fresh probe frame, including call overhead and argument encoding. These figures exclude outer transaction intrinsic gas and calldata fees. The verifier figures are specific to the vectors and the probe's call order. [Gas probe and test](../test/fragments/SlhCapabilityFragments.t.sol#L23) · [Foundry fragment profile](../test/fragments/foundry.fragments.toml) · [Parity lock](../parity.lock.json)

| Measurement | Prague | Osaka |
| --- | ---: | ---: |
| `verifyPure`, A (`j=5`) | 856,821 gas | 856,821 gas |
| `verifyPure`, D (`j=4`) | 791,036 gas | 791,036 gas |
| `fragmentOf`, A (`j=5`) | 5,775 gas | 5,775 gas |
| `executeFragment`, successful spend with A (`j=5`) | 946,291 gas | 946,291 gas |
| Standard signature | 7,856 B | 7,856 B |
| Locked `GlauxSlhVerifier` runtime | 2,058 B | 2,058 B |
| Fragment suite | 20/20 passed | 20/20 passed |

Python grinding runs off chain and is independent of the EVM hardfork. Candidate counts are deterministic for these fixtures. The times below are a reference run of the standard-library Python generator. They measure the candidate search alone, before FORS and XMSS signing. Wall time varies by machine and run. [Vector fixture](../vectors/fragments/fragment_vectors.json) · [Python timing code](../scripts/fragments/slh_fragments.py#L680)

| Vector | Role | Layer `j` | Prefix | Candidates | Python grind |
| --- | --- | ---: | ---: | ---: | ---: |
| A | Normal spend | 5 | 9 bits | 991 | 0.003 s |
| B | Sibling of A | 5 | 9 bits | 646 | 0.002 s |
| C | Duress | 5 | 9 bits | 169 | 0.001 s |
| D | Separate class | 4 | 18 bits | 138,607 | 0.462 s |

The Python verifier matched **14/14** ACVP verdicts in the Pure `SLH-DSA-SHA2-128s` group. Both the Python and EVM verifiers accepted all four positive vectors and rejected **5/5** negative controls, covering `crossFragmentSplice`, `ungroundRandomizer`, `forsMutation`, `lowerXmssMutation`, and `wrongContext`. [ACVP checker](../scripts/fragments/slh_fragments.py#L730) · [Positive and negative tests](../test/fragments/SlhCapabilityFragments.t.sol#L125)

## Use Cases & Comparison Table

- **Duress or panic mode.** The signer puts the duress salt in the signed `tag`. A matching `keccak256(abi.encodePacked(tag, fragmentId))` freezes the executor, consumes the nonce, and emits the same `FragmentExecuted` event as the normal path. It skips the target call and transfers no ETH. Verified requests follow the same decoy path while frozen. Against an observer who inspects only the immediate application event, both paths match; however, against a **protocol-aware coercer** who constructs `req.tag` before asking the victim to sign, checks `keccak256(tag, fragmentOf(M, sig)) == duressCommitment` offline, simulates with `eth_call`, or compares `gasUsed` and `frozen` storage, this v1 on-chain mechanism does **not** provide coercion resistance (true coercion resistance requires delayed escrow confirmation). [Duress path](../examples/fragments/SlhFragmentPolicyExecutor.sol#L154) · [Duress test](../test/fragments/SlhCapabilityFragments.t.sol#L285)
- **Agent and session spending limits.** Give an agent a directly issued fragment under a class key and fund the executor with a capped native ETH spending pocket. Fragments have separate nonces and can be individually revoked. The class budget is aggregate across its fragments and uses a **fixed (tumbling) time window** resetting at `periodStart + k * periodSeconds`, so up to `2 * periodBudget` can be spent across a window boundary unless replaced by a sliding/decaying allowance. Separate class configurations can enforce distinct caps. [Spend accounting](../examples/fragments/SlhFragmentPolicyExecutor.sol#L247) · [Budget test](../test/fragments/SlhCapabilityFragments.t.sol#L224)
- **Selective disclosure of a policy class.** An application can show authorization under a chosen class using a valid request signature and its extracted fragment ID. The verifier already has the class key, so every fragment can use the same zero-enrollment path. The submitted request, class, and fragment ID are visible to observers who have the public inputs. [Execution checks](../examples/fragments/SlhFragmentPolicyExecutor.sol#L154)

| Approach | How the EVM checks policy | Trade-off |
| --- | --- | --- |
| SLH-DSA capability fragments | Verify a signature with the existing SLH-DSA verifier and derive class membership from its certified subtree. | No per-fragment registration. Off-chain issuance and grinding add signing work, and the full signature travels with each request. |
| Classic ECDSA session keys | Verify the session signature and enforce a registered grant or an owner-signed permission. | Familiar, compact signatures and flexible permissions. A registered grant needs setup, while a signed grant can travel with the request. ECDSA supplies classical security. [Wallet permissions](https://eips.ethereum.org/EIPS/eip-7715) |
| Custom post-quantum (PQ) signature extensions | Verify a new wire format or a policy-specific signature extension. | Explicit policy fields can avoid prefix grinding. The extension requires verifier and signing support and its own security review. |
| STARK-wrapped policies | Verify a proof that a signature and policy checks satisfy a defined statement. | Can express richer predicates. A zero-knowledge construction can hide witness data. Requires a prover and on-chain proof verifier, with costs that depend on the statement and implementation. [STARK construction](https://starkware.co/wp-content/uploads/2022/05/STARK-paper.pdf) |

## Security Model & Honest Limitations

- **Research status.** Use this unaudited PoC for testnet and research only. The parity lock marks the verifier deployments `canonical: false`. The fixture keys derive from public test inputs, and the construction has no completed delegated-security proof. The ACVP check covers Pure signature verification. [Parity lock](../parity.lock.json) · [Research scope](../research/capability-fragments/README.md#scope-boundaries-and-limitations)
- **Direct issuance only.** In v1, subordinate delegation is forbidden and out of scope. The fragment signing key holder generates its subtree and each fragment signature. The class issuer directly certifies each subtree once and must prevent reuse of its parent WOTS+ leaf across restarts. The PoC tracks issued IDs in memory. Reserve the class key for issuing fragments, since ordinary signing could reuse a parent leaf that already certified a fragment. [Issuer and signer](../scripts/fragments/slh_fragments.py#L544)
- **FORS binding and grinding cost.** `H_msg` derives the FORS message digest and the tree and leaf coordinates from `R`, the public key, and the framed request. Verification reconstructs the FORS public key at those coordinates and authenticates it through the hypertree. Changing `R` or the request can change both the FORS digest and the coordinates, so a candidate prefix alone cannot authorize an execution. For `s_j = 54 − 9j` prefix bits, a uniformly distributed candidate hits a specified fragment with probability `2^-s_j`. The expected search is $2^{s_j}$ candidates, or $2^{s_j+1}$ if the design also fixes an independent digest bit. The v1 duress signal uses the signed `tag` commitment, so the measured grind covers the prefix alone. `j=5` needs 512 candidates on average and `j=4` needs 262,144. Dropping another layer would add nine prefix bits and multiply the expected work by 512, which puts `j=4` and `j=5` at the practical bounds explored here. [Digest and index derivation](../scripts/fragments/slh_fragments.py#L196) · [FORS and hypertree verification](../scripts/fragments/slh_fragments.py#L491) · [Candidate search](../scripts/fragments/slh_fragments.py#L653)
- **Keyed randomizer.** Every candidate must be `R_i = PRF_msg(SK.prf_f, addrnd_i, M')`. The signer derives `addrnd_i` from a secret key and the candidate counter, and `M'` is the Pure-framed request. Keep the counter inside that keyed derivation and use the `PRF_msg` output as `R_i`. The verifier authenticates the resulting signature and has no access to the signing secrets needed to check how the signer derived `R`. [Candidate generation](../scripts/fragments/slh_fragments.py#L653) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
- **EIP-150 and atomicity.** The executor reverts with `ExecutionFailed` if the target call fails, including when it exhausts its forwarded gas. The revert rolls back both the nonce and budget writes. This is a call-success check. `Request` omits `minGas`, and EIP-150 can cap the gas forwarded to the recipient. A target that returns success under reduced gas can consume the nonce. Requests also lack an expiry, so a reverted request can be retried while its nonce is current and its fragment remains active. [Execution code](../examples/fragments/SlhFragmentPolicyExecutor.sol#L154) · [Rollback test](../test/fragments/SlhCapabilityFragments.t.sol#L394) · [EIP-150](https://eips.ethereum.org/EIPS/eip-150)
- **ERC-7562 canonical mempool.** A packed ERC-4337 UserOperation carrying the raw signature occupies **8,320 B** when ABI-encoded as a single argument with empty `initCode`, `callData`, and `paymasterAndData`. This already exceeds the **8,192 B** standard bundler limit. The current Solidity verifier also exceeds the `500,000`-gas validation ceiling. Use a direct transaction, a private relay, or a bundler that explicitly accepts both the larger envelope and the required validation gas if verifying in validation. [Calldata analysis](INTEGRATION.md#calldata-and-gas) · [ERC-7562 limits](https://eips.ethereum.org/EIPS/eip-7562#limitations)
- **Asset scope and recovery.** The caps meter `req.value` only. Keep tokens and external approvals out of the executor, since arbitrary target calldata can move assets or exercise approvals without spending native ETH. An optional `pqRoot()` pin halts fragment execution after root rotation until the controller re-attests. The controller can withdraw native ETH even while frozen or after a root rotation. [Execution and recovery code](../examples/fragments/SlhFragmentPolicyExecutor.sol#L154)

## Exact Reproduction Commands

Run from the repository root with Python 3.11 or later, Foundry 1.7.1, and Solidity 0.8.28 installed. Generate the vectors into the ignored cache and compare them byte for byte with the fixture used by Foundry. The metrics file records the local timings. [Python CLI](../scripts/fragments/slh_fragments.py#L1097) · [Foundry fragment profile](../test/fragments/foundry.fragments.toml)

```sh
python3 scripts/fragments/slh_fragments.py --check-acvp
python3 scripts/fragments/slh_fragments.py \
  --generate-vectors cache/fragments-docs/fragment_vectors.json \
  --verify-vectors cache/fragments-docs/fragment_vectors.json \
  --metrics-out cache/fragments-docs/metrics.json
cmp vectors/fragments/fragment_vectors.json cache/fragments-docs/fragment_vectors.json
```

Run the same fragment suite under Prague and Osaka. The dedicated profile grants Foundry read access to the committed vectors. `FOUNDRY_HARDFORK` selects the execution rules and the compiler targets Prague in both runs. The `-vv` flag prints the measurements. [Fragment suite](../test/fragments/SlhCapabilityFragments.t.sol) · [Foundry configuration](https://www.getfoundry.sh/config/index.html)

```sh
FOUNDRY_CONFIG=test/fragments/foundry.fragments.toml FOUNDRY_HARDFORK=prague \
  forge test --offline --match-path 'test/fragments/*' --out out --cache-path cache/fragments-prague -vv

FOUNDRY_CONFIG=test/fragments/foundry.fragments.toml FOUNDRY_HARDFORK=osaka \
  forge test --offline --match-path 'test/fragments/*' --out out-osaka --cache-path cache/fragments-osaka -vv

python3 scripts/check_parity.py --out out
python3 scripts/check_parity.py --out out-osaka
cast sig 'verifyPure(bytes,bytes,bytes,bytes)'
```
