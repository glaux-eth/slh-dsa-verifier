// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhDsaVerifier} from "../src/ISlhDsaVerifier.sol";

/// @notice Unaudited example for a chain with an optional EIP-8538-style precompile.
contract PrecompileFallbackExample {
    ISlhDsaVerifier public immutable verifier;
    address public immutable nativeTarget;
    uint256 public immutable nativeGasLimit;

    constructor(ISlhDsaVerifier verifier_, address nativeTarget_, uint256 nativeGasLimit_) {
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
        if (ctx.length == 0 && nativeTarget != address(0)) {
            (bool success, bytes memory result) =
                nativeTarget.staticcall{gas: nativeGasLimit}(bytes.concat(pk, signature, message));
            if (success && result.length == 32) {
                uint256 verdict = abi.decode(result, (uint256));
                if (verdict <= 1) return verdict == 1;
            }
        }
        return verifier.verifyPure(pk, ctx, message, signature);
    }
}
