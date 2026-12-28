# SLH-DSA capability fragments: reproducible PoC

Research artifact. Unaudited. The test key material is derived from a public seed and must never protect value.

The frozen v0.1.0 files `src/GlauxSlhVerifier.sol`, `src/ISlhDsaVerifier.sol` and `foundry.toml` remain byte-identical to `72ab0f7`.
Version `v0.2.0` added `src/Erc7913SlhVerifier.sol`, `src/VerifierCodehash.sol` and the OP Sepolia entry in `parity.lock.json`.
See the [capability fragments guide](../../docs/CAPABILITY_FRAGMENTS.md) for gas measurements and limitations.

```sh
git diff 72ab0f7 -- src/GlauxSlhVerifier.sol src/ISlhDsaVerifier.sol foundry.toml   # must print nothing
```

## Artifacts

| Path | Purpose |
| --- | --- |
| `scripts/fragments/slh_fragments.py` | Pure-Python FIPS 205 SLH-DSA-SHA2-128s, fragment issuer, delegate signer, vector generator and checker (stdlib only). |
| `vectors/fragments/fragment_vectors.json` | Deterministic vectors written by `--generate-vectors`. |
| `examples/fragments/SlhFragmentPolicyExecutor.sol` | Opt-in policy executor that calls the unmodified `GlauxSlhVerifier`. |
| `test/fragments/SlhCapabilityFragments.t.sol` | Foundry suite: vectors on the real verifier, executor flows, gas logs. |
| `test/fragments/foundry.fragments.toml` | Prague profile with read access to `./vectors/fragments`. |
| `test/fragments/foundry.fragments.osaka.toml` | Osaka profile with the same vector access and isolated calls. |

## Commands

```sh
python3 scripts/fragments/slh_fragments.py --check-acvp
python3 scripts/fragments/slh_fragments.py \
    --generate-vectors vectors/fragments/fragment_vectors.json \
    --verify-vectors vectors/fragments/fragment_vectors.json
# Optional: --metrics-out /tmp/fragment_metrics.json records wall times (non-deterministic) outside the vectors.

FOUNDRY_CONFIG=test/fragments/foundry.fragments.toml \
    forge test --offline --match-path 'test/fragments/*' -vv
FOUNDRY_CONFIG=test/fragments/foundry.fragments.osaka.toml \
    forge test --offline --match-path 'test/fragments/*' --out out-osaka --cache-path cache/fragments-osaka -vv
```

The root profiles allow reads from `./out`, `./out-osaka` and `./test/vectors/acvp` only, so Foundry skips
tests that need fragment vectors. Both fragment profiles compile for Prague and check the execution fork with `CLZ`.

## Construction

The parameters are SLH-DSA-SHA2-128s: n=16, h=63, d=7, h'=9, a=12, k=14, w=16. Hypertree layer 0 signs the FORS
key; layer 6 is the top tree whose root is PK.root. `idx_tree` has 54 bits.

* **Fragment.** A fragment at layer j owns one layer-j XMSS tree, plus everything below it. That is every
  `idx_tree` whose top `54 - 9j` bits equal the fragment id. j=5 gives 512 fragments (9-bit prefix). j=4 gives
  262,144 fragments (18-bit prefix).
* **Issuance.** The delegate generates its own `SK.seed_f` and `SK.prf_f` under the shared public PK.seed. It
  sends the issuer the root of its layer-j tree at address `fragment_id`. The issuer signs that root once with the
  parent WOTS+ leaf at layer j+1. It returns the upper authentication chain: the XMSS signatures of layers
  j+1..6, `704*(6-j)` bytes. The issuer never exports `SK.seed`, and it refuses a second certification under the
  same parent leaf.
* **Delegate signing.** The delegate computes candidates `R_i = PRF_msg(SK.prf_f, addrnd_i, M')`, where
  `addrnd_i` is derived from a delegate-secret key. It rejection-samples until `idx_tree` from `H_msg` lies in its
  prefix, then signs FORS and layers 0..j with its own seed and appends the upper chain. The result is a standard
  7,856-byte FIPS 205 signature under the master PK. Expected work is 512 (j=5) or 262,144 (j=4) H_msg
  evaluations. The vectors record the exact candidate count, and the generator logs wall time.
* **Classes.** Each fixed layer uses its own master keypair: `classes.j5.pk` covers A, B and C, and
  `classes.j4.pk` covers D. A j=4 executor therefore never accepts j=5 signatures, and vice versa. The executor
  pins one key and one layer, and there is no subordinate delegation.

### Issuer obligations (not enforceable on chain)

* A class key must never produce ordinary SLH-DSA signatures. Ordinary signing would reuse a parent WOTS+ leaf
  that already certified a delegate root.
* Fragment ids are issued at most once. The PoC issuer's in-memory registry stands in for durable state.

## Vectors

The positive vectors are A (j=5, normal spend), B (j=5, sibling of A), C (j=5, duress, where the signed `tag`
is the duress salt) and D (j=4, 18-bit prefix).

The signed message is `abi.encodePacked(uint256 chainid, address executor, uint64 nonce, address to, uint256
value, bytes32 tag, bytes data)` under the context `glaux.slh-capability-fragment.v1`. The vectors bind chain id
31337 and executor address `0x0000000000000000000000000000000000f4a6e7`. The Foundry suite runs the executor
constructor at that address.

### Negative controls

The Python and EVM verifiers reject all five cases.

1. `crossFragmentSplice`: A's lower signature joined to B's upper chain.
2. `ungroundRandomizer`: a genuine keyed candidate R from delegate A whose `idx_tree` falls outside A's prefix,
   carrying A's valid upper chain.
3. `forsMutation`: one FORS byte flipped.
4. `lowerXmssMutation`: one byte flipped in the delegate's layer-2 XMSS signature.
5. `wrongContext`: A's exact signature presented under another context string.

## Executor semantics

* The constructor pins the verifier, its code hash, `pkCap`, `fixedLayerJ` (4 or 5), the controller `account`,
  an optional `pinnedPqRoot`, `duressCommitment = keccak256(abi.encodePacked(bytes32 salt, uint256 fragmentId))`,
  and the class policy (`maxPerCallValue`, `periodBudget`, `periodSeconds`).
* `executeFragment` runs these steps in order:
  1. pqRoot pin check.
  2. Recompute `H_msg` and extract `(idxTree, fragmentId)`.
  3. Per-fragment nonce check.
  4. Revocation bit check.
  5. `verifyPure`: a revert bubbles, and `false` reverts with `InvalidSignature`.
  6. Consume the nonce.
  7. Duress or frozen requests take the silent path; all others check `req.to` (`address(0)`, `address(this)`,
     and `account` revert `InvalidTarget`), enforce the caps, and execute the call. A failed call reverts
     everything, so no nonce or budget is committed.
* Duress freezes the executor without reverting or moving funds. Both paths emit `FragmentExecuted`, which
  indexes `fragmentId`. For the same nonce, target and value, the fields match only if the signer reuses the
  normal fragment ID. While frozen, every verified request takes the decoy path until `account` calls
  `unfreeze()`. Observers can read `frozen` and identify the trigger from the public commitment and calldata.
* Execution stops with `PqRootChanged` whenever `account.pqRoot()` differs from the pin. It resumes after
  `account` calls `reattestPqRoot()`.
* Emergency evacuation: `account` can call `withdraw(to, value)` at any time, including while `frozen` or after
  a `pqRoot()` rotation, to recover native ETH without re-enabling compromised delegate keys.

## Scope boundaries and limitations

* **Not ERC-7562 public-mempool compatible:** a `7,856`-byte SLH-DSA signature plus request framing exceeds
  ERC-7562's `8,192`-byte UserOperation size ceiling (and `verifyPure` exceeds the `500,000`-gas validation cap,
  while `pqRoot()` / `codehash` reads touch external state). Execution targets the direct native transaction path.
* **Unaudited PoC & `canonical: false` testnets:** this PoC has no completed delegated-security proof and no
  external audit. The verifier deployments recorded in `parity.lock.json` are unaudited testnet candidates
  (`canonical: false`); do not hold real funds in this executor.
* **Native ETH only & no request expiry:** spending caps meter `req.value` only, while arbitrary calldata is
  forwarded to any target other than `address(0)`, `address(this)`, or `account`; because token transfers carry
  `req.value == 0`, the executor must never hold ERC-20/721/1155 tokens or external approvals. `Request` omits
  `validUntil` and `minGas`, so transiently failed signatures stay replayable until their nonce is consumed or
  their fragment is revoked.
* Python has no stdlib Keccak-256, so the duress commitment is computed in Solidity from the salt and fragment id
  published in the vectors.
