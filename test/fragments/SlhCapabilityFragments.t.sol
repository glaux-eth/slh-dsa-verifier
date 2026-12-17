// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";
import {
    IPqRootAccount,
    SlhFragmentPolicyExecutor as Executor
} from "../../examples/fragments/SlhFragmentPolicyExecutor.sol";

contract MockPqRootAccount is IPqRootAccount {
    bytes32 public pqRoot;

    constructor(bytes32 root) {
        pqRoot = root;
    }

    function rotate(bytes32 root) external {
        pqRoot = root;
    }
}

/// @dev Measures from a fresh call frame so the test contract's large JSON memory does not skew the numbers.
contract FragmentGasProbe {
    function verifyGas(GlauxSlhVerifier verifier, bytes memory pk, bytes memory ctx, bytes memory m, bytes memory sig)
        external
        view
        returns (bool valid, uint256 gasUsed)
    {
        uint256 start = gasleft();
        valid = verifier.verifyPure(pk, ctx, m, sig);
        gasUsed = start - gasleft();
    }

    function fragmentOfGas(Executor executor, bytes memory m, bytes memory sig)
        external
        view
        returns (uint256 fragmentId, uint256 gasUsed)
    {
        uint256 start = gasleft();
        (, fragmentId) = executor.fragmentOf(m, sig);
        gasUsed = start - gasleft();
    }

    function executeGas(Executor executor, Executor.Request memory req, bytes memory sig)
        external
        returns (uint256 gasUsed)
    {
        uint256 start = gasleft();
        executor.executeFragment(req, sig);
        gasUsed = start - gasleft();
    }
}

/// @notice Runs the Python-generated capability fragment vectors against the unmodified GlauxSlhVerifier and the
/// opt-in SlhFragmentPolicyExecutor.
/// @dev Separate suites keep each test contract below the Osaka profile's 24,576-byte limit.
/// Only the fragment profiles allow vector reads. Root profiles skip tests marked withVectors.
abstract contract FragmentTestBase is Test {
    string internal constant VECTORS = "vectors/fragments/fragment_vectors.json";
    address internal constant EXECUTOR = address(0xF4A6E7);

    struct Vector {
        bytes pk;
        bytes ctx;
        bytes message;
        bytes sig;
    }

    GlauxSlhVerifier internal verifier;
    MockPqRootAccount internal account;
    bool private vectorsReadable;

    function setUp() public {
        verifier = new GlauxSlhVerifier();
        account = new MockPqRootAccount(keccak256("glaux.pq-root.v1"));
        try vm.readFile(VECTORS) returns (string memory) {
            vectorsReadable = true;
        } catch Error(string memory reason) {
            if (!_contains(bytes(reason), bytes("not allowed to be accessed"))) {
                revert(reason);
            }
        } catch (bytes memory raw) {
            if (!_contains(raw, bytes("not allowed to be accessed"))) {
                assembly ("memory-safe") {
                    revert(add(raw, 32), mload(raw))
                }
            }
        }
    }

    modifier withVectors() {
        if (!vectorsReadable) {
            vm.skip(true, "vectors/fragments unreadable: use FOUNDRY_CONFIG=test/fragments/foundry.fragments.toml");
        }
        _;
    }

    function _config(bytes memory pk, uint8 j) internal view returns (Executor.Config memory cfg) {
        cfg.verifier = verifier;
        cfg.verifierCodehash = address(verifier).codehash;
        cfg.pkCap = bytes32(pk);
        cfg.fixedLayerJ = j;
        cfg.account = address(account);
        cfg.maxPerCallValue = 10 ether;
        cfg.periodBudget = 100 ether;
        cfg.periodSeconds = 1 days;
    }

    /// @dev Runs the constructor at the fixed EXECUTOR address bound into the Python-signed messages.
    function _deploy(Executor.Config memory cfg) internal returns (Executor) {
        // Load the artifact so each test contract need not embed the executor's creation code.
        bytes memory creationCode = vm.getCode("SlhFragmentPolicyExecutor.sol:SlhFragmentPolicyExecutor");
        vm.etch(EXECUTOR, abi.encodePacked(creationCode, abi.encode(cfg)));
        (bool success, bytes memory runtime) = EXECUTOR.call("");
        require(success, "executor constructor reverted");
        vm.etch(EXECUTOR, runtime);
        vm.deal(EXECUTOR, 100 ether);
        return Executor(payable(EXECUTOR));
    }

    /// @dev Executes a positive vector, asserting the event, nonce and whether value actually moved.
    function _executeAndAssert(Executor executor, string memory json, string memory key, bool transfers) internal {
        Executor.Request memory req = _request(json, key);
        bytes memory sig = vm.parseJsonBytes(json, string.concat(key, ".signature"));
        uint256 fragmentId = vm.parseJsonUint(json, string.concat(key, ".fragmentId"));
        uint256 before = req.to.balance;

        vm.expectEmit(EXECUTOR);
        emit Executor.FragmentExecuted(fragmentId, req.nonce, req.to, req.value);
        uint256 returned = executor.executeFragment(req, sig);

        assertEq(returned, fragmentId, key);
        assertEq(req.to.balance - before, transfers ? req.value : 0, key);
        assertEq(uint256(executor.fragmentNonce(fragmentId)), uint256(req.nonce) + 1, key);
    }

    function _vector(string memory json, string memory key) internal pure returns (Vector memory v) {
        v.pk = vm.parseJsonBytes(json, string.concat(key, ".pk"));
        v.ctx = vm.parseJsonBytes(json, string.concat(key, ".context"));
        v.message = vm.parseJsonBytes(json, string.concat(key, ".message"));
        v.sig = vm.parseJsonBytes(json, string.concat(key, ".signature"));
    }

    function _request(string memory json, string memory key) internal pure returns (Executor.Request memory req) {
        string memory path = string.concat(key, ".request");
        req.to = vm.parseJsonAddress(json, string.concat(path, ".to"));
        req.value = vm.parseJsonUint(json, string.concat(path, ".value"));
        req.nonce = uint64(vm.parseJsonUint(json, string.concat(path, ".nonce")));
        req.tag = vm.parseJsonBytes32(json, string.concat(path, ".tag"));
        req.data = vm.parseJsonBytes(json, string.concat(path, ".data"));
    }

    function _contains(bytes memory haystack, bytes memory needle) private pure returns (bool) {
        if (needle.length == 0 || needle.length > haystack.length) return false;
        uint256 limit = haystack.length - needle.length;
        for (uint256 i = 0; i <= limit; ++i) {
            bool matched = true;
            for (uint256 j = 0; j < needle.length; ++j) {
                if (haystack[i + j] != needle[j]) {
                    matched = false;
                    break;
                }
            }
            if (matched) return true;
        }
        return false;
    }
}

contract SlhCapabilityFragmentsTest is FragmentTestBase {
    bytes32 private constant LOCKED_VERIFIER_CODEHASH =
        0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;
    uint256 private constant SIG_BYTES = 7856;
    uint256 private constant HT_OFFSET = 2928;
    uint256 private constant XMSS_SIG_BYTES = 704;

    function test_verifierIsUnmodified() public view {
        assertEq(address(verifier).codehash, LOCKED_VERIFIER_CODEHASH);
    }

    function test_fragmentExecutionHardfork() public {
        // Both the root and fragment Osaka configs compile for Prague. Exercise CLZ (EIP-7939) at runtime.
        bool expectOsaka = vm.contains(vm.envOr("FOUNDRY_CONFIG", string("")), ".osaka.toml");
        address probe = address(0xC1A2);
        // PUSH1 1, CLZ, PUSH0, MSTORE, PUSH1 32, PUSH0, RETURN
        vm.etch(probe, hex"60011e5f5260205ff3");
        (bool success, bytes memory result) = probe.staticcall{gas: 10_000}("");
        assertEq(success, expectOsaka, "unexpected CLZ support");
        if (success) assertEq(abi.decode(result, (uint256)), 255);
        string memory fork = vm.getEvmVersion();
        assertEq(fork, expectOsaka ? "osaka" : "prague", "execution hardfork");
        emit log_named_string("Execution hardfork", fork);
    }

    function test_vectorFileMetadata() public withVectors {
        string memory json = vm.readFile(VECTORS);
        assertEq(vm.parseJsonString(json, ".format"), "glaux.slh-capability-fragments/1");
        assertEq(vm.parseJsonString(json, ".parameterSet"), "SLH-DSA-SHA2-128s");
        assertEq(vm.parseJsonBytes(json, ".context"), bytes("glaux.slh-capability-fragment.v1"));
        assertEq(vm.parseJsonUint(json, ".chainId"), block.chainid);
        assertEq(vm.parseJsonAddress(json, ".executor"), EXECUTOR);
        assertEq(vm.parseJsonUint(json, ".classes.j5.fragmentCount"), 512);
        assertEq(vm.parseJsonUint(json, ".classes.j4.fragmentCount"), 262_144);
        assertEq(vm.parseJsonUint(json, ".classes.j5.upperChainBytes"), 704);
        assertEq(vm.parseJsonUint(json, ".classes.j4.upperChainBytes"), 1408);
    }

    function test_positiveVectorsVerifyOnUnmodifiedVerifier() public withVectors {
        string memory json = vm.readFile(VECTORS);
        string[4] memory keys = [string(".positive.A"), ".positive.B", ".positive.C", ".positive.D"];
        for (uint256 i = 0; i < keys.length; ++i) {
            Vector memory v = _vector(json, keys[i]);
            assertTrue(verifier.verifyPure(v.pk, v.ctx, v.message, v.sig), keys[i]);
            assertTrue(vm.parseJsonBool(json, string.concat(keys[i], ".expected")), keys[i]);
            _assertFragmentStructure(json, keys[i], v.sig);
        }

        // A, B and C share the j=5 class key; D belongs to the separate j=4 class key.
        bytes memory pk5 = vm.parseJsonBytes(json, ".classes.j5.pk");
        assertEq(vm.parseJsonBytes(json, ".positive.A.pk"), pk5);
        assertEq(vm.parseJsonBytes(json, ".positive.B.pk"), pk5);
        assertEq(vm.parseJsonBytes(json, ".positive.C.pk"), pk5);
        assertEq(vm.parseJsonBytes(json, ".positive.D.pk"), vm.parseJsonBytes(json, ".classes.j4.pk"));
        assertEq(vm.parseJsonUint(json, ".positive.D.layerJ"), 4);
    }

    function test_negativeControlsRejectedByUnmodifiedVerifier() public withVectors {
        string memory json = vm.readFile(VECTORS);
        string[5] memory keys = [
            string(".negative.crossFragmentSplice"),
            ".negative.ungroundRandomizer",
            ".negative.forsMutation",
            ".negative.lowerXmssMutation",
            ".negative.wrongContext"
        ];
        for (uint256 i = 0; i < keys.length; ++i) {
            Vector memory v = _vector(json, keys[i]);
            assertFalse(verifier.verifyPure(v.pk, v.ctx, v.message, v.sig), keys[i]);
            assertFalse(vm.parseJsonBool(json, string.concat(keys[i], ".expected")), keys[i]);
        }

        Vector memory a = _vector(json, ".positive.A");
        uint256 upperOffset = HT_OFFSET + XMSS_SIG_BYTES * 6;
        {
            // (1) Fragment A lower signature || fragment B upper chain.
            bytes memory splice = vm.parseJsonBytes(json, ".negative.crossFragmentSplice.signature");
            assertEq(vm.parseJsonUint(json, ".negative.crossFragmentSplice.spliceOffset"), upperOffset);
            assertEq(_slice(splice, 0, upperOffset), _slice(a.sig, 0, upperOffset));
            assertEq(_slice(splice, upperOffset, SIG_BYTES), vm.parseJsonBytes(json, ".positive.B.upperChain"));
        }
        {
            // (2) Valid upper chain of A, but R grinds idx_tree outside A's prefix.
            bytes memory unground = vm.parseJsonBytes(json, ".negative.ungroundRandomizer.signature");
            assertEq(_slice(unground, upperOffset, SIG_BYTES), _slice(a.sig, upperOffset, SIG_BYTES));
            uint256 prefix = vm.parseJsonUint(json, ".negative.ungroundRandomizer.idxTreePrefix");
            assertNotEq(prefix, vm.parseJsonUint(json, ".positive.A.fragmentId"));
        }
        // (3) and (4): exactly one byte differs, inside FORS and inside the delegate's lower XMSS layers.
        _assertSingleByteDiff(a.sig, vm.parseJsonBytes(json, ".negative.forsMutation.signature"), 16, HT_OFFSET);
        _assertSingleByteDiff(
            a.sig, vm.parseJsonBytes(json, ".negative.lowerXmssMutation.signature"), HT_OFFSET, upperOffset
        );
        {
            // (5) A's exact signature and message under another context; valid only under the fragment context.
            Vector memory w = _vector(json, ".negative.wrongContext");
            assertEq(w.sig, a.sig);
            assertEq(w.message, a.message);
            assertTrue(keccak256(w.ctx) != keccak256(a.ctx));
            assertTrue(verifier.verifyPure(w.pk, a.ctx, w.message, w.sig));
        }
    }

    function _assertFragmentStructure(string memory json, string memory key, bytes memory sig) private pure {
        uint256 layerJ = vm.parseJsonUint(json, string.concat(key, ".layerJ"));
        uint256 offset = vm.parseJsonUint(json, string.concat(key, ".upperChainOffset"));
        bytes memory upper = vm.parseJsonBytes(json, string.concat(key, ".upperChain"));
        assertEq(offset, HT_OFFSET + XMSS_SIG_BYTES * (layerJ + 1), key);
        assertEq(upper.length, XMSS_SIG_BYTES * (6 - layerJ), key);
        assertEq(_slice(sig, offset, SIG_BYTES), upper, key);
        uint256 idxTree = vm.parseJsonUint(json, string.concat(key, ".idxTree"));
        assertEq(idxTree >> (9 * layerJ), vm.parseJsonUint(json, string.concat(key, ".fragmentId")), key);
    }

    function _assertSingleByteDiff(bytes memory base, bytes memory mutated, uint256 lo, uint256 hi) private pure {
        assertEq(mutated.length, base.length);
        uint256 diffs;
        uint256 at;
        for (uint256 i = 0; i < base.length; ++i) {
            if (base[i] != mutated[i]) {
                ++diffs;
                at = i;
            }
        }
        assertEq(diffs, 1);
        assertGe(at, lo);
        assertLt(at, hi);
    }

    function _slice(bytes memory data, uint256 start, uint256 end) private pure returns (bytes memory out) {
        out = new bytes(end - start);
        for (uint256 i = 0; i < out.length; ++i) {
            out[i] = data[start + i];
        }
    }
}

contract FragmentSpendTest is FragmentTestBase {
    function test_executorValidClassSpend() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Vector memory a = _vector(json, ".positive.A");
        Executor executor = _deploy(_config(a.pk, 5));
        Executor.Request memory req = _request(json, ".positive.A");

        assertEq(executor.executionMessage(req), a.message, "Python and Solidity message framing");
        assertEq(executor.FRAGMENT_CONTEXT(), a.ctx);
        (uint256 idxTree, uint256 fragmentId) = executor.fragmentOf(a.message, a.sig);
        assertEq(idxTree, vm.parseJsonUint(json, ".positive.A.idxTree"));
        assertEq(fragmentId, vm.parseJsonUint(json, ".positive.A.fragmentId"));

        _executeAndAssert(executor, json, ".positive.A", true);
        assertEq(executor.periodSpent(), req.value);
    }

    function test_executorPerCallCapRejection() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Vector memory a = _vector(json, ".positive.A");
        Executor.Config memory cfg = _config(a.pk, 5);
        cfg.maxPerCallValue = 0.5 ether;
        Executor executor = _deploy(cfg);
        Executor.Request memory req = _request(json, ".positive.A");

        vm.expectRevert(abi.encodeWithSelector(Executor.PerCallCapExceeded.selector, req.value, 0.5 ether));
        executor.executeFragment(req, a.sig);
        assertEq(uint256(executor.fragmentNonce(vm.parseJsonUint(json, ".positive.A.fragmentId"))), 0);
        assertEq(executor.periodSpent(), 0);
    }

    function test_executorPeriodBudgetRejection() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Executor.Config memory cfg = _config(vm.parseJsonBytes(json, ".classes.j5.pk"), 5);
        cfg.maxPerCallValue = 2 ether;
        cfg.periodBudget = 2 ether;
        Executor executor = _deploy(cfg);

        uint256 boundary = executor.periodStart() + cfg.periodSeconds;
        vm.warp(boundary - 1);
        _executeAndAssert(executor, json, ".positive.A", true);
        Executor.Request memory reqB = _request(json, ".positive.B");
        bytes memory sigB = vm.parseJsonBytes(json, ".positive.B.signature");
        vm.expectRevert(abi.encodeWithSelector(Executor.PeriodBudgetExceeded.selector, 3 ether, cfg.periodBudget));
        executor.executeFragment(reqB, sigB);
        assertEq(uint256(executor.fragmentNonce(vm.parseJsonUint(json, ".positive.B.fragmentId"))), 0);

        // One second later B alone can spend the full class budget, despite A's 1 ETH spend.
        vm.warp(boundary);
        _executeAndAssert(executor, json, ".positive.B", true);
        assertEq(executor.periodStart(), boundary);
        assertEq(executor.periodSpent(), cfg.periodBudget);
    }

    function test_executorReplayRejected() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Vector memory a = _vector(json, ".positive.A");
        Executor executor = _deploy(_config(a.pk, 5));
        Executor.Request memory req = _request(json, ".positive.A");
        uint256 fragmentId = vm.parseJsonUint(json, ".positive.A.fragmentId");

        _executeAndAssert(executor, json, ".positive.A", true);
        vm.expectRevert(abi.encodeWithSelector(Executor.InvalidNonce.selector, fragmentId, uint64(1), uint64(0)));
        executor.executeFragment(req, a.sig);
        assertEq(uint256(executor.fragmentNonce(fragmentId)), 1);
        assertEq(executor.periodSpent(), req.value);
    }

    function test_executorBitmapRevocation() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Vector memory a = _vector(json, ".positive.A");
        Executor executor = _deploy(_config(a.pk, 5));
        Executor.Request memory reqA = _request(json, ".positive.A");
        uint256 idA = vm.parseJsonUint(json, ".positive.A.fragmentId");
        uint256 idB = vm.parseJsonUint(json, ".positive.B.fragmentId");

        vm.expectRevert(Executor.Unauthorized.selector);
        executor.revoke(idA);
        vm.prank(address(account));
        executor.revoke(idA);
        assertTrue(executor.isRevoked(idA));
        assertFalse(executor.isRevoked(idB));
        assertEq(executor.revokedBitmap(idA >> 8), uint256(1) << (idA & 255));

        vm.expectRevert(abi.encodeWithSelector(Executor.FragmentRevoked.selector, idA));
        executor.executeFragment(reqA, a.sig);
        assertEq(uint256(executor.fragmentNonce(idA)), 0);

        // The sibling fragment under the same parent XMSS tree is unaffected.
        _executeAndAssert(executor, json, ".positive.B", true);

        vm.expectRevert(abi.encodeWithSelector(Executor.FragmentOutOfRange.selector, uint256(512)));
        vm.prank(address(account));
        executor.revoke(512);
    }
}

contract FragmentControlTest is FragmentTestBase {
    function test_executorDuressSilentDecoyFreeze() public withVectors {
        string memory json = vm.readFile(VECTORS);
        bytes32 salt = vm.parseJsonBytes32(json, ".duress.salt");
        uint256 duressId = vm.parseJsonUint(json, ".duress.fragmentId");
        Executor.Config memory cfg = _config(vm.parseJsonBytes(json, ".classes.j5.pk"), 5);
        cfg.duressCommitment = keccak256(abi.encodePacked(salt, duressId));
        Executor executor = _deploy(cfg);
        uint256 spentByA = vm.parseJsonUint(json, ".positive.A.request.value");

        // An honest fragment spends normally while the commitment is armed.
        _executeAndAssert(executor, json, ".positive.A", true);
        uint256 vault = EXECUTOR.balance;
        {
            // Fragment C signs the coerced request; its tag opens the commitment. No revert, no value, freeze.
            Executor.Request memory reqC = _request(json, ".positive.C");
            assertEq(reqC.tag, salt);
            assertEq(vm.parseJsonUint(json, ".positive.C.fragmentId"), duressId);
            assertFalse(executor.frozen());
            _executeAndAssert(executor, json, ".positive.C", false);
            assertTrue(executor.frozen());
            assertEq(reqC.to.balance, 0);
        }
        assertEq(EXECUTOR.balance, vault);
        assertEq(executor.periodSpent(), spentByA);

        // While frozen, every verified request takes the same silent decoy path.
        _executeAndAssert(executor, json, ".positive.B", false);
        assertEq(EXECUTOR.balance, vault);
        assertEq(executor.periodSpent(), spentByA);

        vm.expectRevert(Executor.Unauthorized.selector);
        executor.unfreeze();
        vm.prank(address(account));
        executor.unfreeze();
        assertFalse(executor.frozen());
    }

    function test_executorPqRootRotationLock() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Vector memory a = _vector(json, ".positive.A");
        Executor.Config memory cfg = _config(a.pk, 5);
        cfg.pinnedPqRoot = account.pqRoot();
        Executor executor = _deploy(cfg);
        Executor.Request memory req = _request(json, ".positive.A");

        bytes32 rotated = keccak256("glaux.pq-root.v2");
        account.rotate(rotated);
        vm.expectRevert(abi.encodeWithSelector(Executor.PqRootChanged.selector, cfg.pinnedPqRoot, rotated));
        executor.executeFragment(req, a.sig);

        vm.expectRevert(Executor.Unauthorized.selector);
        executor.reattestPqRoot();
        vm.prank(address(account));
        executor.reattestPqRoot();
        assertEq(executor.pinnedPqRoot(), rotated);

        _executeAndAssert(executor, json, ".positive.A", true);
    }
}

contract FragmentValidationTest is FragmentTestBase {
    function test_executorLayer4FragmentD() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Vector memory d = _vector(json, ".positive.D");
        Executor executor = _deploy(_config(d.pk, 4));
        assertEq(uint256(executor.fixedLayerJ()), 4);

        (uint256 idxTree, uint256 fragmentId) = executor.fragmentOf(d.message, d.sig);
        assertEq(idxTree, vm.parseJsonUint(json, ".positive.D.idxTree"));
        assertEq(fragmentId, vm.parseJsonUint(json, ".positive.D.fragmentId"));
        assertEq(idxTree >> 36, fragmentId);
        assertLt(fragmentId, 1 << 18);
        assertGe(fragmentId, 1 << 9);

        _executeAndAssert(executor, json, ".positive.D", true);
        uint256 iterations = vm.parseJsonUint(json, ".positive.D.iterations");
        emit log_named_uint("fragment D (j=4, 18-bit prefix) grinding iterations", iterations);
    }

    function test_executorRejectsOtherClassSignature() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Executor executor = _deploy(_config(vm.parseJsonBytes(json, ".classes.j4.pk"), 4));
        Executor.Request memory req = _request(json, ".positive.A");
        bytes memory sig = vm.parseJsonBytes(json, ".positive.A.signature");

        vm.expectRevert(Executor.InvalidSignature.selector);
        executor.executeFragment(req, sig);
    }

    function test_executorNegativeControlsRevertWithoutCommitting() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Vector memory a = _vector(json, ".positive.A");
        Executor executor = _deploy(_config(a.pk, 5));
        Executor.Request memory req = _request(json, ".positive.A");
        string[4] memory keys = [
            string(".negative.crossFragmentSplice"),
            ".negative.ungroundRandomizer",
            ".negative.forsMutation",
            ".negative.lowerXmssMutation"
        ];
        for (uint256 i = 0; i < keys.length; ++i) {
            bytes memory sig = vm.parseJsonBytes(json, string.concat(keys[i], ".signature"));
            vm.expectRevert(Executor.InvalidSignature.selector);
            executor.executeFragment(req, sig);
        }
        assertEq(uint256(executor.fragmentNonce(vm.parseJsonUint(json, ".positive.A.fragmentId"))), 0);
        assertEq(executor.periodSpent(), 0);

        _executeAndAssert(executor, json, ".positive.A", true);
    }

    function test_executorFailedCallDoesNotCommit() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Vector memory a = _vector(json, ".positive.A");
        Executor executor = _deploy(_config(a.pk, 5));
        Executor.Request memory req = _request(json, ".positive.A");

        // PUSH0 PUSH0 REVERT
        vm.etch(req.to, hex"5f5ffd");
        vm.expectRevert(Executor.ExecutionFailed.selector);
        executor.executeFragment(req, a.sig);
        assertEq(uint256(executor.fragmentNonce(vm.parseJsonUint(json, ".positive.A.fragmentId"))), 0);
        assertEq(executor.periodSpent(), 0);

        vm.etch(req.to, "");
        _executeAndAssert(executor, json, ".positive.A", true);
    }
}

contract FragmentConstructorTest is FragmentTestBase {
    function test_executorConstructorGuards() public {
        Executor.Config memory cfg = _config(new bytes(32), 3);
        vm.expectRevert(abi.encodeWithSelector(Executor.UnsupportedLayer.selector, uint8(3)));
        new Executor(cfg);

        cfg.fixedLayerJ = 5;
        cfg.verifierCodehash = keccak256("not the verifier");
        vm.expectRevert(Executor.VerifierCodehashMismatch.selector);
        new Executor(cfg);

        cfg.verifierCodehash = address(verifier).codehash;
        cfg.pinnedPqRoot = keccak256("stale root");
        vm.expectRevert(abi.encodeWithSelector(Executor.PqRootChanged.selector, cfg.pinnedPqRoot, account.pqRoot()));
        new Executor(cfg);

        cfg.pinnedPqRoot = bytes32(0);
        cfg.periodSeconds = 0;
        vm.expectRevert(Executor.InvalidPolicy.selector);
        new Executor(cfg);

        cfg.periodSeconds = 1 days;
        cfg.account = address(0);
        vm.expectRevert(Executor.InvalidAccount.selector);
        new Executor(cfg);
    }
}

contract FragmentGasTest is FragmentTestBase {
    function test_gasMeasurements() public withVectors {
        string memory json = vm.readFile(VECTORS);
        FragmentGasProbe probe = new FragmentGasProbe();
        _logVerify(probe, json, ".positive.A", "bare GlauxSlhVerifier.verifyPure gas (fragment A, j=5)");
        _logVerify(probe, json, ".positive.D", "bare GlauxSlhVerifier.verifyPure gas (fragment D, j=4)");

        Vector memory a = _vector(json, ".positive.A");
        Executor executor = _deploy(_config(a.pk, 5));
        (uint256 fragmentId, uint256 extractCost) = probe.fragmentOfGas(executor, a.message, a.sig);
        assertEq(fragmentId, vm.parseJsonUint(json, ".positive.A.fragmentId"));
        emit log_named_uint("H_msg idx_tree/fragment extraction gas (fragmentOf call)", extractCost);

        uint256 executeCost = probe.executeGas(executor, _request(json, ".positive.A"), a.sig);
        assertEq(uint256(executor.fragmentNonce(fragmentId)), 1);
        emit log_named_uint("full executeFragment gas (fragment A, j=5)", executeCost);
    }

    function _logVerify(FragmentGasProbe probe, string memory json, string memory key, string memory label) private {
        Vector memory v = _vector(json, key);
        (bool valid, uint256 cost) = probe.verifyGas(verifier, v.pk, v.ctx, v.message, v.sig);
        assertTrue(valid, key);
        emit log_named_uint(label, cost);
    }
}

contract FragmentRecoveryTest is FragmentTestBase {
    function test_accountCanWithdrawDuringFreezeAndPqRootRotation() public withVectors {
        string memory json = vm.readFile(VECTORS);
        bytes32 salt = vm.parseJsonBytes32(json, ".duress.salt");
        uint256 duressId = vm.parseJsonUint(json, ".duress.fragmentId");
        Executor.Config memory cfg = _config(vm.parseJsonBytes(json, ".classes.j5.pk"), 5);
        cfg.duressCommitment = keccak256(abi.encodePacked(salt, duressId));
        cfg.pinnedPqRoot = account.pqRoot();
        Executor executor = _deploy(cfg);

        // Trigger duress freeze (vector C).
        _executeAndAssert(executor, json, ".positive.C", false);
        assertTrue(executor.frozen());

        // Rotate account.pqRoot() as well so normal executeFragment is blocked by both freeze and PqRootChanged.
        account.rotate(keccak256("glaux.pq-root.v2"));

        address payable sink = payable(address(0x000000000000000000000000000000000000bEEF));
        uint256 before = sink.balance;

        // Non-account caller is rejected.
        vm.expectRevert(Executor.Unauthorized.selector);
        executor.withdraw(sink, 1 ether);

        // Zero recipient is rejected.
        vm.prank(address(account));
        vm.expectRevert(Executor.ZeroAddress.selector);
        executor.withdraw(payable(address(0)), 1 ether);

        // Account evacuates full balance even while frozen and pqRoot-rotated.
        uint256 balance = address(executor).balance;
        vm.prank(address(account));
        vm.expectEmit(EXECUTOR);
        emit Executor.NativeWithdrawn(sink, balance);
        executor.withdraw(sink, balance);

        assertEq(address(executor).balance, 0);
        assertEq(sink.balance - before, balance);
    }

    function test_executorRejectsAccountAsTargetWithoutCommitting() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Vector memory a = _vector(json, ".positive.A");
        Executor.Request memory req = _request(json, ".positive.A");
        uint256 fragmentId = vm.parseJsonUint(json, ".positive.A.fragmentId");

        Executor.Config memory cfg = _config(a.pk, 5);
        cfg.account = req.to;
        cfg.pinnedPqRoot = bytes32(0);
        Executor executor = _deploy(cfg);

        vm.expectRevert(abi.encodeWithSelector(Executor.InvalidTarget.selector, req.to));
        executor.executeFragment(req, a.sig);

        assertEq(uint256(executor.fragmentNonce(fragmentId)), 0);
        assertEq(executor.periodSpent(), 0);
    }

    function test_withdrawRevertsWhenRecipientRejectsEth() public withVectors {
        string memory json = vm.readFile(VECTORS);
        Executor executor = _deploy(_config(vm.parseJsonBytes(json, ".classes.j5.pk"), 5));

        vm.prank(address(account));
        vm.expectRevert(Executor.ExecutionFailed.selector);
        executor.withdraw(payable(address(account)), 1 ether);
    }
}
