# SLH-DSA Capability Fragments on the EVM

## Overview & Key Properties

SLH-DSA capability fragments let many delegated keys sign under one class public key. Each delegate produces a standard FIPS 205 `SLH-DSA-SHA2-128s` (SPHINCS+) signature, and the unmodified `GlauxSlhVerifier` accepts it. A policy executor derives the delegate's fragment ID from the signature and applies spending limits, a nonce, revocation and an optional duress freeze.

**Unaudited research. Use on testnets only.** The shared verifier deployments are candidates (`canonical: false`). See [use cases and trade-offs](#use-cases--honest-trade-offs), [measurements](#verified-measurements-prague--osaka) and [reproduction commands](#exact-reproduction-commands).

To land in its assigned fragment, the signer searches keyed `R = PRF_msg` candidates. The executor recovers the fragment ID with `fragmentOf`. [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [Policy executor](../examples/fragments/SlhFragmentPolicyExecutor.sol) · [Gas test](../test/fragments/SlhCapabilityFragments.t.sol#L564)

A fragment is one XMSS subtree at a fixed SLH-DSA hypertree layer `j`. Its ID is the high `54 − 9j` bits of the `idx_tree` output from `H_msg`. The executor pins one class public key and one layer. The issuer certifies each fragment's subtree root off chain using the parent WOTS+ leaf. The fragment signing key holder assembles `R`, the FORS signature, and the lower XMSS signatures with the certified upper authentication chain. The executor applies its configured policy to the verified class member and uses the fragment ID to check the nonce, revocation status, and duress commitment. [Reference signer](../scripts/fragments/slh_fragments.py#L601) · [Policy executor](../examples/fragments/SlhFragmentPolicyExecutor.sol#L120)

Zero on-chain enrollment means deploying one policy configuration per class and accepting valid fragment signatures without registering each fragment or making an enrollment transaction. Issuance still happens off chain, and the executor tracks per-fragment nonces and revocation bits. Every fragment in the class shares the same native ETH per-call cap and period budget. [Policy executor](../examples/fragments/SlhFragmentPolicyExecutor.sol#L85-L89)

### Signed request and verifier ABI

Sign the bytes returned by `executionMessage(req)` using the Pure SLH-DSA context `glaux.slh-capability-fragment.v1`. The executor passes the context separately to the verifier, which applies the FIPS 205 Pure framing. The chain ID and executor address bind the signature to the deployment. When encoding off chain, follow the packed order below. The [`Request` struct](../examples/fragments/SlhFragmentPolicyExecutor.sol#L51-L57) declares the fields in a different order. [Request encoding](../examples/fragments/SlhFragmentPolicyExecutor.sol#L215) · [Verifier ABI reference](INTEGRATION_GUIDE.md#abi-and-signing-inputs)

```solidity
function executionMessage(Request calldata req) public view returns (bytes memory) {
    return abi.encodePacked(block.chainid, address(this), req.nonce, req.to, req.value, req.tag, req.data);
}
```

| Field | Solidity type |
| --- | --- |
| `block.chainid` | `uint256` |
| `address(this)` (executor) | `address` |
| `req.nonce` | `uint64` |
| `req.to` | `address` |
| `req.value` | `uint256` |
| `req.tag` | `bytes32` |
| `req.data` | `bytes` |

The verifier entry point is `verifyPure(bytes,bytes,bytes,bytes)` with selector `0x3187b2d4`. Pass the class public key (`PK.seed || PK.root`), context, encoded request, and raw signature in that order. For the encoded request `M`, `(idxTree, fragmentId) = fragmentOf(M, sig)` derives both indices from the signature randomizer, public key, and framed message. Treat the ID as authenticated only when `verifyPure` returns `true`. [Verifier interface](../src/ISlhDsaVerifier.sol) · [Fragment extraction](../examples/fragments/SlhFragmentPolicyExecutor.sol#L223)

Set `Config.verifierCodehash` to `runtime_keccak` from the [parity lock](../parity.lock.json). The executor checks the deployed code against the hash you supply at construction and before each execution. It has no built-in copy of the locked hash. For ordinary spends, the target must differ from the zero address, the executor and the controller. [Execution checks](../examples/fragments/SlhFragmentPolicyExecutor.sol#L154-L176)

## Verified Measurements (Prague & Osaka)

Both profiles compile the same verifier bytecode for Prague. The [fork probe](../test/fragments/SlhCapabilityFragments.t.sol#L182) checks the running EVM version and executes `CLZ(1)`. The opcode fails on Prague and returns 255 on Osaka. The [Osaka profile](../test/fragments/foundry.fragments.osaka.toml) also enables Foundry call isolation, matching [the root Osaka configuration](../foundry.osaka.toml). The [Prague profile](../test/fragments/foundry.fragments.toml) leaves isolation off.

[FragmentGasProbe](../test/fragments/SlhCapabilityFragments.t.sol#L24) measures each external call from a fresh call frame, including argument encoding and call overhead. The figures exclude transaction intrinsic gas and calldata fees.

| Measurement | Prague | Osaka (isolated) |
| --- | ---: | ---: |
| `verifyPure`, A (`j=5`) | 856,821 gas | 856,821 gas |
| `verifyPure`, D (`j=4`) | 791,036 gas | 793,536 gas |
| `fragmentOf`, standalone call with A (`j=5`) | 5,775 gas | 8,275 gas |
| `executeFragment`, first spend with A (`j=5`) | 946,291 gas | 955,291 gas |
| Standard signature | 7,856 B | 7,856 B |
| Locked `GlauxSlhVerifier` runtime | 2,058 B | 2,058 B |
| Fragment suite | 21/21 passed | 21/21 passed |

In the [gas test](../test/fragments/SlhCapabilityFragments.t.sol#L564), A spends 1 ETH with empty target calldata. The nonce advances from 0 to 1, `periodSpent` starts at zero, and the recipient is cold. The [fixture](../test/fragments/SlhCapabilityFragments.t.sol#L99) disables both the `pqRoot` pin and duress commitment. On Prague, earlier calls have warmed the verifier and executor by the time of the **946,291 gas** spend. On isolated Osaka, each probe call starts with the verifier and executor cold. Running Prague with `--isolate` reproduced all four Osaka gas figures.

The **5,775 gas** Prague measurement covers a standalone external `fragmentOf` call. The [executor](../examples/fragments/SlhFragmentPolicyExecutor.sol#L159) calls `fragmentOf` internally, so the standalone figure cannot be used as its incremental cost.

Python grinding runs off chain and is independent of the EVM hardfork. Candidate counts are deterministic for these fixtures. The times below are a reference run of the standard-library Python generator. They measure the candidate search alone, before FORS and XMSS signing. Wall time varies by machine and run. [Vector fixture](../vectors/fragments/fragment_vectors.json) · [Python timing code](../scripts/fragments/slh_fragments.py#L687-L689)

| Vector | Role | Layer `j` | Prefix | Candidates | Python grind |
| --- | --- | ---: | ---: | ---: | ---: |
| A | Normal spend | 5 | 9 bits | 991 | 0.003 s |
| B | Sibling of A | 5 | 9 bits | 646 | 0.002 s |
| C | Duress | 5 | 9 bits | 169 | 0.001 s |
| D | Separate class | 4 | 18 bits | 138,607 | 0.462 s |

The Python verifier matched **14/14** ACVP verdicts in the Pure `SLH-DSA-SHA2-128s` group. Both the Python and EVM verifiers accepted all four positive vectors and rejected **5/5** negative controls, covering `crossFragmentSplice`, `ungroundRandomizer`, `forsMutation`, `lowerXmssMutation`, and `wrongContext`. [ACVP checker](../scripts/fragments/slh_fragments.py#L730) · [Positive and negative tests](../test/fragments/SlhCapabilityFragments.t.sol#L209-L272)

## Use Cases & Honest Trade-offs

Fragments fit experiments that need many delegates under one shared policy, where registering each key on chain is undesirable. They are a poor fit when each delegate needs its own budget, allowed targets or expiry.

| Use case | What the executor provides | What it does not provide |
| --- | --- | --- |
| **Delegated spending class** | One class key and one native ETH policy for up to 512 fragments (`j=5`) or 262,144 fragments (`j=4`) | Per-fragment budgets, target or function allowlists, token limits, or request expiry |
| **Agent pockets** | A separate signing key, nonce and revocation bit for each agent | A separate balance. One agent can spend the whole class budget. For isolated pockets, use one executor and one class key per agent. |
| **Duress signal** | A signed `tag` that freezes the executor without reverting | Coercion resistance |
| **Selective privacy** | No on-chain list of issued fragments. The duress fragment ID stays behind a salted commitment until it is used. | Anonymity. Each request reveals its fragment ID, and requests from the same fragment are linkable. |

### Compared with other approaches

| Approach | On-chain setup | Policy | Main cost |
| --- | --- | --- | --- |
| SLH-DSA capability fragments | One executor per class. No registration per fragment. | Shared by the class: per-call cap, period budget, revocation and duress freeze | Off-chain issuance and grinding, plus a 7,856 B signature on every request |
| ERC-7579 session-key module | Install a module. Then register each grant, or carry an owner-signed grant with the request. | Set by the module. Can include targets, functions, amounts and expiry for each key. | Module trust and setup. ECDSA session keys have compact signatures and classical security only. [ERC-7579](https://eips.ethereum.org/EIPS/eip-7579) · [Wallet permissions](https://eips.ethereum.org/EIPS/eip-7715) |
| Separate SLH-DSA keys | Register each 32 B public key, or authorize it with a signed grant | Independent for each key | Setup for each key, with the same signature size and a similar verification cost. Needs no grinding or issuer leaf tracking. |
| Custom post-quantum signature extension | A new verifier | Explicit policy fields in the signature format | A separate security review, plus new verifier and signer support |
| STARK-wrapped policy | A proof verifier | Can express richer rules. A zero-knowledge construction can hide witness data. | A prover and proof verification, with costs that depend on the statement. [STARK construction](https://starkware.co/wp-content/uploads/2022/05/STARK-paper.pdf) |

If you need a few long-lived delegates with different permissions, separate keys are simpler. Fragments become useful when the number of delegates makes registration the bottleneck.

### Limits to plan for

- **The canonical ERC-4337 mempool will not carry these requests.** A UserOperation with the raw signature is at least **8,320 B**, above the **8,192 B** limit in ERC-7562. [Details](#scope-and-limitations)
- **Zero enrollment still uses storage.** The executor stores class state: the budget period, the amount spent, the freeze flag and an optional root pin. Each fragment also writes a nonce slot on its first successful request. Revocation uses one bit per fragment, with 256 fragments in each storage word. [Executor storage](../examples/fragments/SlhFragmentPolicyExecutor.sol#L78-L89)
- **Issuance is invisible on chain.** The executor cannot count issued fragments or detect a reused parent leaf. Anyone holding the class secret can authorize new fragments, so its compromise compromises the class.
- **Budget windows and duress have hard limits.** The next section gives the exact bounds.
- **Nothing here is audited.** The construction has no completed delegated-security proof.

### Policy behavior in detail

- **Duress or panic mode.** The signer puts the duress salt in the signed `tag`. When `keccak256(abi.encodePacked(tag, fragmentId))` matches the public `duressCommitment`, the executor freezes. The triggering request and every verified request while frozen consume a nonce, skip the target call and transfer no ETH. Normal and duress executions both emit [`FragmentExecuted`](../examples/fragments/SlhFragmentPolicyExecutor.sol#L91) with an indexed `fragmentId`. For the same nonce, target and value, the event fields match only when the signer reuses their normal fragment ID for duress. The fixture uses distinct IDs for A and C.

  **This mechanism provides no coercion resistance.** A coercer can choose the tag before signing. Anyone with the calldata can derive the fragment ID from the second return value of `fragmentOf(M, sig)` and check the commitment offline. Observers can also simulate the call or inspect gas use and the public `frozen` flag. [Duress check](../examples/fragments/SlhFragmentPolicyExecutor.sol#L237) · [Duress test](../test/fragments/SlhCapabilityFragments.t.sol#L406)
- **Agent and session spending limits.** Fragments have separate nonces and revocation bits. They share a class budget for native ETH, so one fragment can spend the entire budget in a period, subject to the per-call cap. The executor uses fixed (tumbling) windows anchored at deployment. A class can spend up to `2 * periodBudget` across a boundary by exhausting one window just before it closes and the next just after it opens. To limit such bursts, the executor would need a different policy, such as a sliding window. [Spend accounting](../examples/fragments/SlhFragmentPolicyExecutor.sol#L248) · [Boundary test](../test/fragments/SlhCapabilityFragments.t.sol#L339)
- **Policy class authorization.** `SlhFragmentPolicyExecutor` pins the class public key `pkCap` and passes it to the stateless `GlauxSlhVerifier` on each verification. A valid signature authorizes a class member without enrolling the fragment on chain. The request, class and fragment ID are public. [Pinned key](../examples/fragments/SlhFragmentPolicyExecutor.sol#L134) · [Verification call](../examples/fragments/SlhFragmentPolicyExecutor.sol#L163)

## Scope and limitations

- **Research status.** The fixture keys derive from public test inputs. Never use them to protect funds. The ACVP check covers Pure signature verification. The delegation scheme has no completed security proof. [Deployment records](../README.md#testnet-deployments) · [Research scope](../research/capability-fragments/README.md#scope-boundaries-and-limitations)
- **Direct issuance only.** In v1, subordinate delegation is forbidden and out of scope. The fragment signing key holder generates its subtree and each fragment signature. The class issuer directly certifies each subtree once and must prevent reuse of its parent WOTS+ leaf across restarts. The PoC tracks issued IDs in memory. Reserve the class key for issuing fragments, since ordinary signing could reuse a parent leaf that already certified a fragment. [Issuer](../scripts/fragments/slh_fragments.py#L544) · [Signer](../scripts/fragments/slh_fragments.py#L601)
- **FORS binding and grinding cost.** `H_msg` derives the FORS message digest and the tree and leaf coordinates from `R`, the public key, and the framed request. Verification reconstructs the FORS public key at those coordinates and authenticates it through the hypertree. Changing `R` or the request can change both the FORS digest and the coordinates, so a candidate prefix alone cannot authorize an execution. For `s_j = 54 − 9j` prefix bits, a uniformly distributed candidate hits a specified fragment with probability `2^-s_j`. The expected search is $2^{s_j}$ candidates, or $2^{s_j+1}$ if the design also fixes an independent digest bit. The v1 duress signal uses the signed `tag` commitment, so the measured grind covers the prefix alone. `j=5` needs 512 candidates on average and `j=4` needs 262,144. Dropping another layer would add nine prefix bits and multiply the expected work by 512, which puts `j=4` and `j=5` at the practical bounds explored here. [Digest and index derivation](../scripts/fragments/slh_fragments.py#L216-L226) · [FORS and hypertree verification](../scripts/fragments/slh_fragments.py#L491) · [Candidate search](../scripts/fragments/slh_fragments.py#L664)
- **Keyed randomizer.** Every candidate must be `R_i = PRF_msg(SK.prf_f, addrnd_i, M')`. The signer derives `addrnd_i` from a secret key and the candidate counter, and `M'` is the Pure-framed request. Keep the counter inside that keyed derivation and use the `PRF_msg` output as `R_i`. The verifier authenticates the resulting signature and has no access to the signing secrets needed to check how the signer derived `R`. [Candidate generation](../scripts/fragments/slh_fragments.py#L658) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
- **EIP-150 and atomicity.** The executor reverts with `ExecutionFailed` if the target call fails, including when it exhausts its forwarded gas. The revert rolls back both the nonce and budget writes. This is a call-success check. `Request` omits `minGas`, and EIP-150 can cap the gas forwarded to the recipient. A target that returns success under reduced gas can consume the nonce. Requests also lack an expiry, so a reverted request can be retried while its nonce is current and its fragment remains active. [Execution code](../examples/fragments/SlhFragmentPolicyExecutor.sol#L165-L176) · [Rollback test](../test/fragments/SlhCapabilityFragments.t.sol#L517) · [EIP-150](https://eips.ethereum.org/EIPS/eip-150)
- **ERC-7562 canonical mempool.** A packed ERC-4337 UserOperation carrying the raw signature occupies **8,320 B** when ABI-encoded as a single argument with empty `initCode`, `callData`, and `paymasterAndData`. This already exceeds the **8,192 B** standard bundler limit. The current Solidity verifier also exceeds the `500,000`-gas validation ceiling. Use a direct transaction, a private relay, or a bundler that explicitly accepts both the larger envelope and the required validation gas if verifying in validation. [Calldata analysis](INTEGRATION_GUIDE.md#calldata-and-gas) · [ERC-7562 limits](https://eips.ethereum.org/EIPS/eip-7562#limitations)
- **Asset scope and recovery.** The caps meter `req.value` only. Keep tokens and external approvals out of the executor, since arbitrary target calldata can move assets or exercise approvals without spending native ETH. An optional `pqRoot()` pin halts fragment execution after root rotation until the controller re-attests. The controller can withdraw native ETH even while frozen or after a root rotation. [Execution and recovery code](../examples/fragments/SlhFragmentPolicyExecutor.sol#L154-L200)

## Exact Reproduction Commands

Run from the repository root with Python 3.11 or later, Foundry 1.7.1, and Solidity 0.8.28 installed.

### Python vectors

To check the committed vectors without regenerating them, run the same command as CI.

```sh
python3 scripts/fragments/slh_fragments.py --check-acvp \
  --verify-vectors vectors/fragments/fragment_vectors.json
```

For a full reproduction, generate the vectors into the ignored cache and compare them byte for byte with the fixture used by Foundry. The metrics file records the local timings. [Python CLI](../scripts/fragments/slh_fragments.py#L1097) · [Foundry fragment profile](../test/fragments/foundry.fragments.toml)

```sh
python3 scripts/fragments/slh_fragments.py --check-acvp
python3 scripts/fragments/slh_fragments.py \
  --generate-vectors cache/fragments-docs/fragment_vectors.json \
  --verify-vectors cache/fragments-docs/fragment_vectors.json \
  --metrics-out cache/fragments-docs/metrics.json
cmp vectors/fragments/fragment_vectors.json cache/fragments-docs/fragment_vectors.json
```

### Foundry suite

Each profile must report 21 passed and 0 skipped. Use these fragment profiles, because the root profiles cannot read the vectors and skip the tests that need them. The Osaka profile selects `hardfork = "osaka"` while keeping `evm_version = "prague"`. Check the `Execution hardfork` log and the gas measurements printed by `-vv`. To compare both forks with isolation enabled, repeat the Prague command with `--isolate`.

```sh
FOUNDRY_CONFIG=test/fragments/foundry.fragments.toml \
  forge test --offline --match-path 'test/fragments/*' --out out --cache-path cache/fragments-prague -vv

FOUNDRY_CONFIG=test/fragments/foundry.fragments.osaka.toml \
  forge test --offline --match-path 'test/fragments/*' --out out-osaka --cache-path cache/fragments-osaka -vv

python3 scripts/check_parity.py --out out
python3 scripts/check_parity.py --out out-osaka
cast sig 'verifyPure(bytes,bytes,bytes,bytes)'
```

The last command prints `0x3187b2d4`. To reproduce only the gas table on Prague, select its test.

```sh
FOUNDRY_CONFIG=test/fragments/foundry.fragments.toml \
  forge test --offline --match-path 'test/fragments/*' --match-test test_gasMeasurements \
  --out out --cache-path cache/fragments-prague -vv
```

These tests in the [fragment suite](../test/fragments/SlhCapabilityFragments.t.sol) back the main claims.

| Claim | Test |
| --- | --- |
| The verifier runtime matches the locked hash | `test_verifierIsUnmodified` |
| Four positive vectors verify | `test_positiveVectorsVerifyOnUnmodifiedVerifier` |
| Five negative controls fail | `test_negativeControlsRejectedByUnmodifiedVerifier` |
| The per-call cap applies | `test_executorPerCallCapRejection` |
| The budget is shared and resets at the window boundary | `test_executorPeriodBudgetRejection` |
| A used nonce is rejected | `test_executorReplayRejected` |
| Revoking one fragment leaves its sibling active | `test_executorBitmapRevocation` |
| The duress tag freezes execution without moving ETH | `test_executorDuressSilentDecoyFreeze` |
| The controller can withdraw while frozen | `test_accountCanWithdrawDuringFreezeAndPqRootRotation` |
