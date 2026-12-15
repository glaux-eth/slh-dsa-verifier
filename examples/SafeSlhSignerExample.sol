// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhDsaVerifier} from "../src/ISlhDsaVerifier.sol";
import {requireLockedVerifier} from "./VerifierCodehash.sol";

/// @notice Unaudited example of an ERC-1271 signer and Safe contract owner.
contract SafeSlhSignerExample {
    ISlhDsaVerifier public immutable verifier;
    bytes32 public immutable publicKey;

    constructor(ISlhDsaVerifier verifier_, bytes32 publicKey_) {
        requireLockedVerifier(address(verifier_));
        verifier = verifier_;
        publicKey = publicKey_;
    }

    function isValidSignature(bytes32 digest, bytes calldata signature) external view returns (bytes4) {
        return _verify(digest, signature) ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }

    // Older Safe versions pass the digest preimage to the contract owner.
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4) {
        return _verify(keccak256(data), signature) ? bytes4(0x20c13b0b) : bytes4(0xffffffff);
    }

    function _verify(bytes32 digest, bytes calldata signature) private view returns (bool) {
        bytes32 boundDigest = keccak256(abi.encode("safe-slh-example-v2", block.chainid, address(this), digest));
        return verifier.verifyPure(
            abi.encodePacked(publicKey), "safe-slh-example-v2", abi.encodePacked(boundDigest), signature
        );
    }
}
