// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhDsaVerifier} from "../src/ISlhDsaVerifier.sol";
import {requireLockedVerifier} from "./VerifierCodehash.sol";

/// @notice Unaudited ERC-7579-style validation hooks for a single account and signing key.
contract Erc7579SlhValidatorExample {
    struct PackedUserOperation {
        address sender;
        uint256 nonce;
        bytes initCode;
        bytes callData;
        bytes32 accountGasLimits;
        uint256 preVerificationGas;
        bytes32 gasFees;
        bytes paymasterAndData;
        bytes signature;
    }

    ISlhDsaVerifier public immutable verifier;
    bytes32 public immutable publicKey;
    address public immutable account;

    constructor(ISlhDsaVerifier verifier_, bytes32 publicKey_, address account_) {
        requireLockedVerifier(address(verifier_));
        verifier = verifier_;
        publicKey = publicKey_;
        account = account_;
    }

    // The account supplies the EntryPoint's UserOp hash. ERC-7562's 8,192-byte encoded
    // UserOp limit and 500,000 verification gas limit block this Solidity path in the public mempool.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash) external view returns (uint256) {
        if (msg.sender != account || userOp.sender != account) return 1;
        return verifier.verifyPure(
            abi.encodePacked(publicKey), "erc7579-userop-example-v1", abi.encodePacked(userOpHash), userOp.signature
        )
            ? 0
            : 1;
    }

    function isValidSignatureWithSender(address sender, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        if (msg.sender != account) return 0xffffffff;
        bytes32 digest = keccak256(abi.encode(block.chainid, account, sender, hash));
        return verifier.verifyPure(
            abi.encodePacked(publicKey), "erc7579-signature-example-v1", abi.encodePacked(digest), signature
        )
            ? bytes4(0x1626ba7e)
            : bytes4(0xffffffff);
    }
}
