// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Verifies Pure SLH-DSA-SHA2-128s signatures under FIPS 205.
interface ISlhDsaVerifier {
    /// @param pk The 32-byte public key, PK.seed || PK.root.
    /// @param ctx The context string, at most 255 bytes.
    /// @param m The raw message.
    /// @param sig The 7,856-byte signature.
    /// @return Whether the signature is valid for the key, context and message.
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool);
}
