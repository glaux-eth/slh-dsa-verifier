// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";

/// @notice Minimal view of an account that publishes its current post-quantum root.
interface IPqRootAccount {
    function pqRoot() external view returns (bytes32);
}

/// @title SLH-DSA capability fragment policy executor (research PoC, unaudited)
/// @notice Executes native-currency calls authorised by SLH-DSA-SHA2-128s signatures from capability fragments
/// of one operational key `pkCap`. A fragment is a delegate-owned XMSS subtree at the fixed hypertree layer
/// `fixedLayerJ`; its identifier is the top 54 - 9j bits of the FIPS 205 `idx_tree`.
/// @dev Opt-in wrapper around the unmodified `GlauxSlhVerifier`. The verifier result is never caught: a revert
/// bubbles and a `false` verdict reverts, so nonces and budgets only change on fully successful executions.
/// Policy is class-wide ("zero enrollment"): every fragment of the class shares `maxPerCallValue` and the
/// tumbling `periodBudget`. Individual fragments can be revoked through a 1-bit bitmap.
/// Duress handling: only `duressCommitment = keccak256(abi.encodePacked(salt, uint256 fragmentId))` is stored.
/// A verified request whose signed `tag` and extracted fragment match the commitment does not revert; it freezes
/// the executor silently. While frozen, every verified request consumes its nonce, moves no value and emits the
/// same event as a real execution. "Silent" means indistinguishable reverts and events; `frozen` stays public,
/// and because `duressCommitment` is public and `tag` travels in calldata, observers can detect the trigger tx.
/// Scope caveats: spending caps meter native ETH (`req.value`) only—this PoC executor must never hold ERC-20/721/1155
/// tokens or hold external protocol approvals. `Request` omits `validUntil`/expiry and `minGas`, so transiently failed
/// signatures remain replayable until their nonce is consumed or their fragment is revoked.
contract SlhFragmentPolicyExecutor {
    /// @notice Constructor configuration.
    /// @dev `verifier`: deployed, unmodified `GlauxSlhVerifier`. `verifierCodehash`: its expected runtime hash.
    /// `pkCap`: operational SLH-DSA public key PK.seed || PK.root. `fixedLayerJ`: 4 (2^18 fragments) or 5 (2^9).
    /// `account`: controller that may revoke, unfreeze and re-attest, and the `pqRoot()` source.
    /// `pinnedPqRoot`: expected `account.pqRoot()`, or zero to disable pinning.
    /// `duressCommitment`: keccak256(abi.encodePacked(bytes32 salt, uint256 fragmentId)), or zero.
    /// `maxPerCallValue`, `periodBudget`, `periodSeconds`: class-wide spending policy.
    struct Config {
        GlauxSlhVerifier verifier;
        bytes32 verifierCodehash;
        bytes32 pkCap;
        uint8 fixedLayerJ;
        address account;
        bytes32 pinnedPqRoot;
        bytes32 duressCommitment;
        uint256 maxPerCallValue;
        uint256 periodBudget;
        uint64 periodSeconds;
    }

    /// @notice A signed execution request.
    /// @dev `nonce` is the expected per-fragment nonce. `tag` is opaque signed data: ordinary signers use random
    /// bytes and the duress signer uses its salt, so both look alike before use.
    struct Request {
        address to;
        uint256 value;
        uint64 nonce;
        bytes32 tag;
        bytes data;
    }

    /// @notice FIPS 205 context string for every fragment signature.
    bytes public constant FRAGMENT_CONTEXT = "glaux.slh-capability-fragment.v1";

    uint256 private constant SIG_BYTES = 7856;
    uint256 private constant TREE_BITS = 54;
    uint256 private constant IDX_TREE_MASK = (1 << TREE_BITS) - 1;

    GlauxSlhVerifier public immutable verifier;
    bytes32 public immutable verifierCodehash;
    bytes32 public immutable pkCap;
    uint8 public immutable fixedLayerJ;
    address public immutable account;
    bytes32 public immutable duressCommitment;
    uint256 public immutable maxPerCallValue;
    uint256 public immutable periodBudget;
    uint64 public immutable periodSeconds;
    uint256 private immutable prefixShift;
    uint256 private immutable fragmentBits;

    /// @notice Pinned `account.pqRoot()`; zero when pinning is disabled.
    bytes32 public pinnedPqRoot;
    /// @notice Start of the current budget period.
    uint64 public periodStart;
    /// @notice Whether the duress freeze is active.
    bool public frozen;
    /// @notice Value spent in the current period.
    uint256 public periodSpent;
    /// @notice Next nonce per fragment identifier.
    mapping(uint256 fragmentId => uint64) public fragmentNonce;
    /// @notice Revocation bitmap: bit `id & 255` of word `id >> 8`.
    mapping(uint256 word => uint256) public revokedBitmap;

    event FragmentExecuted(uint256 indexed fragmentId, uint64 nonce, address indexed to, uint256 value);
    event FragmentRevocation(uint256 indexed fragmentId);
    event PqRootReattested(bytes32 pqRoot);
    event Unfrozen();
    event NativeWithdrawn(address indexed to, uint256 value);

    error UnsupportedLayer(uint8 layer);
    error VerifierCodehashMismatch();
    error InvalidPolicy();
    error InvalidAccount();
    error InvalidTarget(address target);
    error ZeroAddress();
    error Unauthorized();
    error PqRootChanged(bytes32 pinned, bytes32 current);
    error PqRootPinningDisabled();
    error InvalidSignatureLength();
    error InvalidSignature();
    error InvalidNonce(uint256 fragmentId, uint64 expected, uint64 provided);
    error FragmentRevoked(uint256 fragmentId);
    error FragmentOutOfRange(uint256 fragmentId);
    error PerCallCapExceeded(uint256 value, uint256 cap);
    error PeriodBudgetExceeded(uint256 spent, uint256 budget);
    error ExecutionFailed();

    modifier onlyAccount() {
        if (msg.sender != account) revert Unauthorized();
        _;
    }

    constructor(Config memory cfg) {
        if (cfg.fixedLayerJ != 4 && cfg.fixedLayerJ != 5) revert UnsupportedLayer(cfg.fixedLayerJ);
        if (cfg.verifierCodehash == bytes32(0) || address(cfg.verifier).codehash != cfg.verifierCodehash) {
            revert VerifierCodehashMismatch();
        }
        if (cfg.account == address(0)) revert InvalidAccount();
        if (cfg.periodSeconds == 0 || cfg.maxPerCallValue > cfg.periodBudget) revert InvalidPolicy();
        if (cfg.pinnedPqRoot != bytes32(0)) {
            bytes32 current = IPqRootAccount(cfg.account).pqRoot();
            if (current != cfg.pinnedPqRoot) revert PqRootChanged(cfg.pinnedPqRoot, current);
        }

        verifier = cfg.verifier;
        verifierCodehash = cfg.verifierCodehash;
        pkCap = cfg.pkCap;
        fixedLayerJ = cfg.fixedLayerJ;
        account = cfg.account;
        duressCommitment = cfg.duressCommitment;
        maxPerCallValue = cfg.maxPerCallValue;
        periodBudget = cfg.periodBudget;
        periodSeconds = cfg.periodSeconds;
        prefixShift = 9 * uint256(cfg.fixedLayerJ);
        fragmentBits = TREE_BITS - 9 * uint256(cfg.fixedLayerJ);

        pinnedPqRoot = cfg.pinnedPqRoot;
        periodStart = uint64(block.timestamp);
    }

    receive() external payable {}

    /// @notice Verifies a fragment signature over `req` and executes it under the class policy.
    /// @param req The signed request.
    /// @param sig The 7,856-byte SLH-DSA-SHA2-128s signature.
    /// @return fragmentId The fragment that authorised the request.
    function executeFragment(Request calldata req, bytes calldata sig) external returns (uint256 fragmentId) {
        _checkPqRoot();
        if (address(verifier).codehash != verifierCodehash) revert VerifierCodehashMismatch();

        bytes memory message = executionMessage(req);
        (, fragmentId) = fragmentOf(message, sig);
        uint64 expected = fragmentNonce[fragmentId];
        if (req.nonce != expected) revert InvalidNonce(fragmentId, expected, req.nonce);
        if (isRevoked(fragmentId)) revert FragmentRevoked(fragmentId);
        if (!verifier.verifyPure(abi.encodePacked(pkCap), FRAGMENT_CONTEXT, message, sig)) revert InvalidSignature();

        fragmentNonce[fragmentId] = expected + 1;
        if (frozen || _isDuress(req.tag, fragmentId)) {
            if (!frozen) frozen = true;
            emit FragmentExecuted(fragmentId, req.nonce, req.to, req.value);
            return fragmentId;
        }

        if (req.to == address(0) || req.to == address(this) || req.to == account) revert InvalidTarget(req.to);
        _spend(req.value);
        (bool success,) = req.to.call{value: req.value}(req.data);
        if (!success) revert ExecutionFailed();
        emit FragmentExecuted(fragmentId, req.nonce, req.to, req.value);
    }

    /// @notice Evacuates native ETH to `to`. Callable by `account` even while frozen or after a `pqRoot()` rotation.
    function withdraw(address payable to, uint256 value) external onlyAccount {
        if (to == address(0)) revert ZeroAddress();
        (bool success,) = to.call{value: value}("");
        if (!success) revert ExecutionFailed();
        emit NativeWithdrawn(to, value);
    }

    /// @notice Revokes one fragment of the class.
    function revoke(uint256 fragmentId) external onlyAccount {
        if (fragmentId >> fragmentBits != 0) revert FragmentOutOfRange(fragmentId);
        revokedBitmap[fragmentId >> 8] |= uint256(1) << (fragmentId & 255);
        emit FragmentRevocation(fragmentId);
    }

    /// @notice Accepts the account's current `pqRoot()` after a rotation.
    function reattestPqRoot() external onlyAccount {
        if (pinnedPqRoot == bytes32(0)) revert PqRootPinningDisabled();
        bytes32 current = IPqRootAccount(account).pqRoot();
        if (current == bytes32(0)) revert PqRootChanged(pinnedPqRoot, current);
        pinnedPqRoot = current;
        emit PqRootReattested(current);
    }

    /// @notice Lifts the duress freeze.
    function unfreeze() external onlyAccount {
        frozen = false;
        emit Unfrozen();
    }

    /// @notice Whether `fragmentId` is revoked.
    function isRevoked(uint256 fragmentId) public view returns (bool) {
        return (revokedBitmap[fragmentId >> 8] >> (fragmentId & 255)) & 1 == 1;
    }

    /// @notice The message M signed for `req`: abi.encodePacked(chainid, this, nonce, to, value, tag, data).
    function executionMessage(Request calldata req) public view returns (bytes memory) {
        return abi.encodePacked(block.chainid, address(this), req.nonce, req.to, req.value, req.tag, req.data);
    }

    /// @notice Recomputes FIPS 205 H_msg for the pure framing and extracts `idx_tree` and the fragment.
    /// @dev H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), 30), with
    /// M' = 0x00 || uint8(|ctx|) || ctx || M. Bytes 21..27 hold idx_tree, reduced modulo 2^54.
    /// The result is only meaningful for signatures that `verifyPure` accepts.
    function fragmentOf(bytes memory message, bytes calldata sig)
        public
        view
        returns (uint256 idxTree, uint256 fragmentId)
    {
        if (sig.length != SIG_BYTES) revert InvalidSignatureLength();
        bytes16 r = bytes16(sig[:16]);
        bytes32 inner =
            sha256(abi.encodePacked(r, pkCap, bytes1(0x00), uint8(FRAGMENT_CONTEXT.length), FRAGMENT_CONTEXT, message));
        bytes32 digest = sha256(abi.encodePacked(r, bytes16(pkCap), inner, bytes4(0)));
        idxTree = (uint256(digest) >> 32) & IDX_TREE_MASK;
        fragmentId = idxTree >> prefixShift;
    }

    function _isDuress(bytes32 tag, uint256 fragmentId) private view returns (bool) {
        return duressCommitment != bytes32(0) && keccak256(abi.encodePacked(tag, fragmentId)) == duressCommitment;
    }

    function _checkPqRoot() private view {
        bytes32 pinned = pinnedPqRoot;
        if (pinned == bytes32(0)) return;
        bytes32 current = IPqRootAccount(account).pqRoot();
        if (current != pinned) revert PqRootChanged(pinned, current);
    }

    function _spend(uint256 value) private {
        if (value > maxPerCallValue) revert PerCallCapExceeded(value, maxPerCallValue);
        uint256 start = periodStart;
        uint256 spent = periodSpent;
        if (block.timestamp >= start + periodSeconds) {
            start += ((block.timestamp - start) / periodSeconds) * periodSeconds;
            periodStart = uint64(start);
            spent = 0;
        }
        spent += value;
        if (spent > periodBudget) revert PeriodBudgetExceeded(spent, periodBudget);
        periodSpent = spent;
    }
}
