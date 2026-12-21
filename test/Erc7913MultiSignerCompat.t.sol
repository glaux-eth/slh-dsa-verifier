// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IntegrationFixture} from "./IntegrationExamples.t.sol";
import {Erc7913SlhVerifier, IERC7913SignatureVerifier} from "../src/Erc7913SlhVerifier.sol";

/// @dev Test-only subset of OpenZeppelin MultiSignerERC7913 and SignatureChecker.
/// Fixed membership, ERC-7913 keys and 65-byte EOA signatures. No account or ERC-1271 logic.
contract MultiSignerHarness {
    mapping(bytes => bool) private authorized;
    uint256 private immutable threshold;

    constructor(bytes[] memory members, uint256 required) {
        require(required > 0 && required <= members.length);
        threshold = required;
        for (uint256 i; i < members.length; ++i) {
            require(members[i].length >= 20 && !authorized[members[i]]);
            authorized[members[i]] = true;
        }
    }

    function verify(bytes32 hash, bytes calldata bundle) external view returns (bool) {
        if (bundle.length == 0) return false;
        (bytes[] memory signers, bytes[] memory signatures) = abi.decode(bundle, (bytes[], bytes[]));
        if (signers.length != signatures.length || signers.length < threshold) return false;
        for (uint256 i; i < signers.length; ++i) {
            if (!authorized[signers[i]]) return false;
            for (uint256 j; j < i; ++j) {
                if (keccak256(signers[i]) == keccak256(signers[j])) return false;
            }
            if (!this.checkSigner(signers[i], hash, signatures[i])) return false;
        }
        return true;
    }

    function checkSigner(bytes calldata signer, bytes32 hash, bytes calldata signature) external view returns (bool) {
        if (signer.length < 20) return false;
        address target = address(bytes20(signer[:20]));
        if (signer.length == 20) {
            if (target == address(0) || target.code.length != 0 || signature.length != 65) return false;
            bytes32 r = bytes32(signature[:32]);
            bytes32 s = bytes32(signature[32:64]);
            if (uint256(s) > 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0) return false;
            return ecrecover(hash, uint8(signature[64]), r, s) == target;
        }
        (bool ok, bytes memory result) =
            target.staticcall(abi.encodeCall(IERC7913SignatureVerifier.verify, (signer[20:], hash, signature)));
        return ok && result.length >= 32
            && abi.decode(result, (bytes32)) == bytes32(IERC7913SignatureVerifier.verify.selector);
    }
}

contract NonMagicVerifier is IERC7913SignatureVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x1626ba7e; // ERC-1271 magic does not authorize an ERC-7913 key.
    }
}

contract Erc7913MultiSignerCompatTest is IntegrationFixture {
    struct Sample {
        Erc7913SlhVerifier adapter;
        bytes key;
        bytes32 hash;
        bytes signature;
        bytes signer;
    }

    function _sample() private returns (Sample memory sample) {
        Vector memory original = _case162();
        sample.adapter = new Erc7913SlhVerifier(address(verifier), address(verifier).codehash, address(0));
        sample.key = original.pk;
        sample.hash = keccak256(original.message);
        sample.signature = vm.parseBytes(vm.trim(vm.readFile("test/vectors/acvp/erc7913-derived.hex")));
        sample.signer = abi.encodePacked(address(sample.adapter), sample.key);
    }

    function _one(bytes memory item) private pure returns (bytes[] memory items) {
        items = new bytes[](1);
        items[0] = item;
    }

    function _bundle(bytes memory signer, bytes memory signature) private pure returns (bytes memory) {
        return abi.encode(_one(signer), _one(signature));
    }

    function test_singleSlhSigner() public {
        Sample memory sample = _sample();
        assertEq(sample.signer.length, 52);
        assertEq(IERC7913SignatureVerifier.verify.selector, bytes4(0x024ad318));
        assertEq(sample.adapter.verify(sample.key, sample.hash, sample.signature), bytes4(0x024ad318));
        MultiSignerHarness account = new MultiSignerHarness(_one(sample.signer), 1);
        assertTrue(account.verify(sample.hash, _bundle(sample.signer, sample.signature)));
    }

    function test_wrongHashAndFlippedSignature() public {
        Sample memory sample = _sample();
        MultiSignerHarness account = new MultiSignerHarness(_one(sample.signer), 1);
        assertFalse(account.verify(sample.hash ^ bytes32(uint256(1)), _bundle(sample.signer, sample.signature)));
        _flipSignatureBit(sample.signature);
        assertFalse(account.verify(sample.hash, _bundle(sample.signer, sample.signature)));
    }

    function test_wrongKeyAndSignatureLengths() public {
        Sample memory sample = _sample();
        _assertMalformed(sample, this.truncate(sample.key), sample.signature);
        _assertMalformed(sample, bytes.concat(sample.key, hex"00"), sample.signature);
        _assertMalformed(sample, sample.key, this.truncate(sample.signature));
        _assertMalformed(sample, sample.key, bytes.concat(sample.signature, hex"00"));
    }

    function truncate(bytes calldata input) external pure returns (bytes memory) {
        return input[:input.length - 1];
    }

    function _assertMalformed(Sample memory sample, bytes memory key, bytes memory signature) private {
        // Register even a malformed key so membership checks cannot mask a dispatch failure.
        bytes memory signer = abi.encodePacked(address(sample.adapter), key);
        MultiSignerHarness account = new MultiSignerHarness(_one(signer), 1);
        assertEq(sample.adapter.verify(key, sample.hash, signature), bytes4(0xffffffff));
        assertFalse(account.verify(sample.hash, _bundle(signer, signature)));
    }

    function test_twoOfThreeHybridQuorum() public {
        Sample memory sample = _sample();
        bytes[] memory members = new bytes[](3);
        members[0] = sample.signer;
        members[1] = abi.encodePacked(vm.addr(1));
        members[2] = abi.encodePacked(vm.addr(2));
        MultiSignerHarness account = new MultiSignerHarness(members, 2);
        assertFalse(account.verify(sample.hash, _bundle(sample.signer, sample.signature)));

        bytes[] memory signers = new bytes[](2);
        bytes[] memory signatures = new bytes[](2);
        signers[0] = sample.signer;
        signatures[0] = sample.signature;
        for (uint256 i = 1; i <= 2; ++i) {
            signers[1] = members[i];
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(i, sample.hash);
            signatures[1] = abi.encodePacked(r, s, v);
            assertTrue(account.verify(sample.hash, abi.encode(signers, signatures)));
        }
        assertFalse(account.verify(sample.hash, abi.encode(signers, _one(sample.signature))));
        _flipSignatureBit(signatures[0]);
        assertFalse(account.verify(sample.hash, abi.encode(signers, signatures)));
    }

    function test_duplicateAndUnregisteredSignersCannotReachQuorum() public {
        Sample memory sample = _sample();
        bytes[] memory members = new bytes[](2);
        members[0] = sample.signer;
        members[1] = abi.encodePacked(vm.addr(1));
        MultiSignerHarness account = new MultiSignerHarness(members, 2);
        bytes[] memory signatures = new bytes[](2);
        signatures[0] = sample.signature;
        signatures[1] = sample.signature;
        members[1] = sample.signer;
        assertFalse(account.verify(sample.hash, abi.encode(members, signatures)));

        members[1] = abi.encodePacked(vm.addr(2));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(2, sample.hash);
        signatures[1] = abi.encodePacked(r, s, v);
        assertFalse(account.verify(sample.hash, abi.encode(members, signatures)));
    }

    function test_nonMagicVerifier() public {
        Sample memory sample = _sample();
        bytes memory signer = abi.encodePacked(address(new NonMagicVerifier()), sample.key);
        MultiSignerHarness account = new MultiSignerHarness(_one(signer), 1);
        assertFalse(account.verify(sample.hash, _bundle(signer, sample.signature)));
    }
}
