// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhDsaVerifier} from "../src/ISlhDsaVerifier.sol";

/// @notice Unaudited example of a one-time native-currency sweep from a delegated EOA.
/// @dev EIP-7702 retains the underlying EOA root key. It can still transact and change delegation.
contract Eip7702SlhDelegateExample {
    ISlhDsaVerifier public immutable verifier;
    bytes32 public immutable publicKey;
    address public immutable account;

    // Keep the flag in a dedicated storage slot of the delegating account.
    bytes32 private constant SWEPT_SLOT = keccak256("slh-dsa-verifier.examples.eip7702.swept");

    error WrongAccount();
    error InvalidRecipient();
    error AlreadySwept();
    error InvalidSignature();
    error TransferFailed();

    constructor(ISlhDsaVerifier verifier_, bytes32 publicKey_, address account_) {
        verifier = verifier_;
        publicKey = publicKey_;
        account = account_;
    }

    function rescueDigest(address recipient) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, account, recipient));
    }

    function sweep(address payable recipient, bytes calldata signature) external {
        if (address(this) != account) revert WrongAccount();
        if (recipient == address(0) || recipient == account) revert InvalidRecipient();
        bytes32 slot = SWEPT_SLOT;
        bool swept;
        assembly ("memory-safe") {
            swept := iszero(iszero(sload(slot)))
        }
        if (swept) revert AlreadySwept();
        if (!verifier.verifyPure(
                abi.encodePacked(publicKey),
                "eip7702-rescue-example-v1",
                abi.encodePacked(rescueDigest(recipient)),
                signature
            )) {
            revert InvalidSignature();
        }
        assembly ("memory-safe") {
            sstore(slot, 1)
        }
        (bool success,) = recipient.call{value: address(this).balance}("");
        if (!success) revert TransferFailed();
    }
}
