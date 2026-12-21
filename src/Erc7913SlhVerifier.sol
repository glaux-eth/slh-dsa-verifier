// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhDsaVerifier} from "./ISlhDsaVerifier.sol";
import {UnexpectedVerifierCodehash, requireLockedVerifier} from "./VerifierCodehash.sol";

interface IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// @notice Optional ERC-7913 adapter for Pure SLH-DSA-SHA2-128s with an empty context.
/// @dev Outside the frozen verifier's audit scope. The caller must domain-separate the hash.
contract Erc7913SlhVerifier is IERC7913SignatureVerifier {
    uint256 private constant NATIVE_GAS_LIMIT = 25_000_000;
    uint256 private constant FALLBACK_GAS_RESERVE = 1_500_000;
    uint256 private constant NATIVE_CALL_OVERHEAD = 5_000;

    ISlhDsaVerifier public immutable verifier;
    bytes32 public immutable expectedCodehash;
    address public immutable precompile;

    error NonPrecompileTarget();

    /// @param verifier_ Shared GlauxSlhVerifier deployment.
    /// @param expectedCodehash_ Must match the locked runtime hash and the deployed code.
    /// @param precompile_ Use address(0) for Solidity only. A native verdict is trusted if enabled.
    constructor(address verifier_, bytes32 expectedCodehash_, address precompile_) {
        requireLockedVerifier(verifier_);
        if (verifier_.codehash != expectedCodehash_) revert UnexpectedVerifierCodehash();
        if (precompile_.code.length != 0) revert NonPrecompileTarget();
        verifier = ISlhDsaVerifier(verifier_);
        expectedCodehash = expectedCodehash_;
        precompile = precompile_;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == type(IERC7913SignatureVerifier).interfaceId || interfaceId == 0x01ffc9a7;
    }

    /// @return The ERC-7913 selector on success or 0xffffffff for invalid keys or signatures.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (key.length != 32 || signature.length != 7856) return 0xffffffff;
        if (address(verifier).codehash != expectedCodehash) return 0xffffffff;
        return _verify(key, hash, signature) ? IERC7913SignatureVerifier.verify.selector : bytes4(0xffffffff);
    }

    function _verify(bytes calldata key, bytes32 hash, bytes calldata signature) private view returns (bool) {
        address target = precompile;
        // Skip targets that acquired code or an EIP-7702 delegation after deployment.
        if (target != address(0) && target.code.length == 0) {
            bytes memory input = bytes.concat(key, signature, hash);
            uint256 available = gasleft();
            if (available > FALLBACK_GAS_RESERVE + NATIVE_CALL_OVERHEAD) {
                uint256 nativeGas = available - FALLBACK_GAS_RESERVE - NATIVE_CALL_OVERHEAD;
                if (nativeGas > NATIVE_GAS_LIMIT) nativeGas = NATIVE_GAS_LIMIT;
                bool success;
                uint256 size;
                uint256 verdict;
                assembly ("memory-safe") {
                    success := staticcall(nativeGas, target, add(input, 32), mload(input), 0, 32)
                    size := returndatasize()
                    verdict := mload(0)
                }
                // Accept only an exact 32-byte canonical verdict (0 or 1); otherwise use Solidity.
                if (success && size == 32 && verdict <= 1) return verdict == 1;
            }
        }
        try verifier.verifyPure(key, "", abi.encodePacked(hash), signature) returns (bool valid) {
            return valid;
        } catch {
            return false;
        }
    }
}
