// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhDsaVerifier} from "../src/ISlhDsaVerifier.sol";
import {requireLockedVerifier} from "./VerifierCodehash.sol";

/// @notice Unaudited example for a chain with an optional EIP-8538-style precompile.
contract PrecompileFallbackExample {
    uint256 private constant FALLBACK_GAS_RESERVE = 1_500_000;
    uint256 private constant NATIVE_CALL_OVERHEAD = 5_000;

    ISlhDsaVerifier public immutable verifier;
    address public immutable nativeTarget;
    uint256 public immutable nativeGasLimit;

    error NonPrecompileTarget();

    constructor(ISlhDsaVerifier verifier_, address nativeTarget_, uint256 nativeGasLimit_) {
        requireLockedVerifier(address(verifier_));
        if (nativeTarget_.code.length != 0) revert NonPrecompileTarget();
        verifier = verifier_;
        nativeTarget = nativeTarget_;
        nativeGasLimit = nativeGasLimit_;
    }

    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        if (pk.length != 32 || signature.length != 7856 || ctx.length > 255) return false;
        // The native ABI uses Pure mode with an empty context and a raw pk || signature || message payload.
        address target = nativeTarget;
        // Code can appear after construction, including an EIP-7702 delegation indicator.
        if (ctx.length == 0 && target != address(0) && target.code.length == 0) {
            bytes memory input = bytes.concat(pk, signature, message);
            uint256 available = gasleft();
            if (available > FALLBACK_GAS_RESERVE + NATIVE_CALL_OVERHEAD) {
                uint256 nativeGas = available - FALLBACK_GAS_RESERVE - NATIVE_CALL_OVERHEAD;
                uint256 gasCap = nativeGasLimit;
                if (nativeGas > gasCap) nativeGas = gasCap;
                bool usable;
                uint256 verdict;
                assembly ("memory-safe") {
                    let success := staticcall(nativeGas, target, add(input, 32), mload(input), 0, 32)
                    verdict := mload(0)
                    usable := and(and(success, eq(returndatasize(), 32)), lt(verdict, 2))
                }
                if (usable) return verdict == 1;
            }
        }
        return verifier.verifyPure(pk, ctx, message, signature);
    }
}
