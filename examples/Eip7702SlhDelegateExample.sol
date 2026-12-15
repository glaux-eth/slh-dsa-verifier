// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ISlhDsaVerifier} from "../src/ISlhDsaVerifier.sol";
import {requireLockedVerifier} from "./VerifierCodehash.sol";

/// @notice Unaudited example of a one-time native-currency sweep from a delegated EOA.
/// @dev EIP-7702 retains the underlying EOA root key. It can still transact and change delegation.
contract Eip7702SlhDelegateExample {
    ISlhDsaVerifier public immutable verifier;
    bytes32 public immutable publicKey;
    address public immutable account;
    address public immutable SELF_IMPL;

    /// @custom:storage-location erc7201:glaux.example.eip7702.slh.v1
    struct RescueStorage {
        bool swept;
        uint64 nonce;
    }

    // keccak256(abi.encode(uint256(keccak256("glaux.example.eip7702.slh.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant RESCUE_SLOT = 0x3c31b4ee7a3acaf8d16c39a0dd359db825e6dc1516fee2b2455b7056c44a8600;

    error WrongAccount();
    error InvalidRecipient();
    error AlreadySwept();
    error InvalidNonce();
    error Expired();
    error InvalidSignature();
    error TransferFailed();

    constructor(ISlhDsaVerifier verifier_, bytes32 publicKey_, address account_) {
        requireLockedVerifier(address(verifier_));
        verifier = verifier_;
        publicKey = publicKey_;
        account = account_;
        SELF_IMPL = address(this);
    }

    receive() external payable {}

    function sweepNonce() external view returns (uint64) {
        return _rescueStorage().nonce;
    }

    function rescueDigest(address recipient, uint64 nonce, uint64 deadline) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, account, SELF_IMPL, recipient, nonce, deadline));
    }

    function sweep(address payable recipient, uint64 nonce, uint64 deadline, bytes calldata signature) external {
        if (address(this) != account) revert WrongAccount();
        if (recipient == address(0) || recipient == account) revert InvalidRecipient();
        RescueStorage storage state = _rescueStorage();
        if (nonce != state.nonce) revert InvalidNonce();
        if (state.swept) revert AlreadySwept();
        if (block.timestamp > deadline) revert Expired();
        if (!verifier.verifyPure(
                abi.encodePacked(publicKey),
                "eip7702-rescue-example-v2",
                abi.encodePacked(rescueDigest(recipient, nonce, deadline)),
                signature
            )) {
            revert InvalidSignature();
        }
        state.swept = true;
        state.nonce = nonce + 1;
        (bool success,) = recipient.call{value: address(this).balance}("");
        if (!success) revert TransferFailed();
    }

    function _rescueStorage() private pure returns (RescueStorage storage state) {
        assembly ("memory-safe") {
            state.slot := RESCUE_SLOT
        }
    }
}
