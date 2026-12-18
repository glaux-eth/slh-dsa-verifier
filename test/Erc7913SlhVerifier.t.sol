// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IntegrationFixture} from "./IntegrationExamples.t.sol";
import {Erc7913SlhVerifier, IERC7913SignatureVerifier} from "../examples/Erc7913SlhVerifier.sol";
import {UnexpectedVerifierCodehash} from "../examples/VerifierCodehash.sol";

contract Erc7913SlhVerifierTest is IntegrationFixture {
    address private constant NATIVE_TARGET = address(0x8538);
    address private constant MODEXP_PRECOMPILE = address(0x05);
    bytes4 private constant INVALID = 0xffffffff;

    function test_supportsInterface() public {
        Erc7913SlhVerifier adapter = _adapter(address(0));
        assertEq(IERC7913SignatureVerifier.verify.selector, bytes4(0x024ad318));
        assertEq(type(IERC7913SignatureVerifier).interfaceId, bytes4(0x024ad318));
        assertTrue(adapter.supportsInterface(0x024ad318));
        assertTrue(adapter.supportsInterface(0x01ffc9a7));
        assertFalse(adapter.supportsInterface(0xffffffff));
    }

    function test_acvpPureAndDerivedDigest() public {
        Erc7913SlhVerifier adapter = _adapter(address(0));
        Vector memory original = _case162();
        _assertOriginal(original);
        assertEq(original.context.length, 0);
        bytes32 hash = keccak256(original.message);
        vm.expectCall(address(0), bytes(""), 0);
        assertEq(adapter.verify(original.pk, hash, _signature()), IERC7913SignatureVerifier.verify.selector);
        assertEq(adapter.verify(original.pk, hash, original.signature), INVALID);
    }

    function test_rejectsBitFlips() public {
        Erc7913SlhVerifier adapter = _adapter(address(0));
        (bytes memory key, bytes32 hash, bytes memory signature) = _sample();
        assertEq(adapter.verify(key, hash ^ bytes32(uint256(1)), signature), INVALID);
        key[0] ^= 0x01;
        assertEq(adapter.verify(key, hash, signature), INVALID);
        key[0] ^= 0x01;
        _flipSignatureBit(signature);
        assertEq(adapter.verify(key, hash, signature), INVALID);
    }

    function test_rejectsWrongLengthsBeforeCallingEitherVerifier() public {
        Erc7913SlhVerifier adapter = _adapter(NATIVE_TARGET);
        (bytes memory key, bytes32 hash, bytes memory signature) = _sample();
        vm.expectCall(NATIVE_TARGET, bytes(""), 0);
        vm.expectCall(address(verifier), bytes(""), 0);
        assertEq(adapter.verify(new bytes(31), hash, signature), INVALID);
        assertEq(adapter.verify(bytes.concat(key, hex"00"), hash, signature), INVALID);
        assertEq(adapter.verify("", hash, signature), INVALID);
        assertEq(adapter.verify(key, hash, new bytes(7855)), INVALID);
        assertEq(adapter.verify(key, hash, bytes.concat(signature, hex"00")), INVALID);
        assertEq(adapter.verify(key, hash, ""), INVALID);
    }

    function test_rejectsWrongVerifierCodehashAtConstruction() public {
        vm.expectRevert(UnexpectedVerifierCodehash.selector);
        new Erc7913SlhVerifier(address(verifier), bytes32(0), address(0));
        vm.expectRevert(UnexpectedVerifierCodehash.selector);
        new Erc7913SlhVerifier(address(this), address(this).codehash, address(0));
    }

    function test_rechecksVerifierCodehashBeforeEitherPath() public {
        Erc7913SlhVerifier nativePath = _adapter(NATIVE_TARGET);
        Erc7913SlhVerifier fallbackPath = _adapter(address(0));
        (bytes memory key, bytes32 hash, bytes memory signature) = _sample();
        vm.etch(address(verifier), hex"00");
        vm.expectCall(NATIVE_TARGET, bytes(""), 0);
        vm.expectCall(address(verifier), bytes(""), 0);
        assertEq(nativePath.verify(key, hash, signature), INVALID);
        assertEq(fallbackPath.verify(key, hash, signature), INVALID);
    }

    function test_verifierRevertReturnsInvalid() public {
        Erc7913SlhVerifier adapter = _adapter(address(0));
        (bytes memory key, bytes32 hash, bytes memory signature) = _sample();
        vm.mockCallRevert(address(verifier), bytes(""), hex"");
        assertEq(adapter.verify(key, hash, signature), INVALID);
    }

    function test_absentPrecompileFallsBackToSolidity() public {
        Erc7913SlhVerifier adapter = _adapter(NATIVE_TARGET);
        (bytes memory key, bytes32 hash, bytes memory signature) = _sample();
        bytes memory payload = bytes.concat(key, signature, hash);
        vm.expectCall(NATIVE_TARGET, payload, 2);
        assertEq(adapter.verify(key, hash, signature), IERC7913SignatureVerifier.verify.selector);
        vm.mockCallRevert(NATIVE_TARGET, payload, hex"");
        vm.etch(NATIVE_TARGET, hex"");
        assertEq(adapter.verify(key, hash, signature), IERC7913SignatureVerifier.verify.selector);
        _flipSignatureBit(signature);
        assertEq(adapter.verify(key, hash, signature), INVALID);
    }

    function test_nativeGasExhaustionStillAllowsSolidityFallback() public {
        // Real EVM MODEXP precompile (0x05) has zero code length and deterministically exhausts
        // all forwarded nativeGas on the 7,920-byte (key || signature || hash) payload on both
        // Prague (EIP-2565 huge Bsize/Esize/Msize) and Osaka (EIP-7823 input bound rejection).
        Erc7913SlhVerifier adapter = _adapter(MODEXP_PRECOMPILE);
        (bytes memory key, bytes32 hash, bytes memory signature) = _sample();
        bytes memory payload = bytes.concat(key, signature, hash);
        assertEq(MODEXP_PRECOMPILE.code.length, 0);
        vm.expectCall(MODEXP_PRECOMPILE, payload);
        vm.expectCall(address(verifier), bytes(""));
        uint256 gasBefore = gasleft();
        bytes4 result = adapter.verify{gas: 2_500_000}(key, hash, signature);
        uint256 gasUsed = gasBefore - gasleft();
        assertEq(result, IERC7913SignatureVerifier.verify.selector);
        assertGt(gasUsed, 900_000);
    }

    function test_nativeVerdictIsFinal() public {
        Erc7913SlhVerifier adapter = _adapter(NATIVE_TARGET);
        (bytes memory key, bytes32 hash, bytes memory signature) = _sample();
        bytes memory payload = bytes.concat(key, signature, hash);
        vm.expectCall(NATIVE_TARGET, payload, 2);
        vm.expectCall(address(verifier), bytes(""), 0);
        _mockNativeCall(payload, abi.encode(true));
        assertEq(adapter.verify(key, hash, signature), IERC7913SignatureVerifier.verify.selector);
        _mockNativeCall(payload, abi.encode(false));
        assertEq(adapter.verify(key, hash, signature), INVALID);
    }

    function test_malformedNativeVerdictFallsBackToSolidity() public {
        Erc7913SlhVerifier adapter = _adapter(NATIVE_TARGET);
        (bytes memory key, bytes32 hash, bytes memory signature) = _sample();
        bytes memory payload = bytes.concat(key, signature, hash);
        vm.expectCall(NATIVE_TARGET, payload, 3);
        _mockNativeCall(payload, hex"01");
        assertEq(adapter.verify(key, hash, signature), IERC7913SignatureVerifier.verify.selector);
        _mockNativeCall(payload, abi.encode(uint256(2)));
        assertEq(adapter.verify(key, hash, signature), IERC7913SignatureVerifier.verify.selector);
        _mockNativeCall(payload, abi.encode(true, true));
        assertEq(adapter.verify(key, hash, signature), IERC7913SignatureVerifier.verify.selector);
        _flipSignatureBit(signature);
        bytes memory badPayload = bytes.concat(key, signature, hash);
        _mockNativeCall(badPayload, abi.encode(uint256(2)));
        assertEq(adapter.verify(key, hash, signature), INVALID);
    }

    function test_rejectsCodeBearingTargetAtConstruction() public {
        vm.expectRevert(Erc7913SlhVerifier.NonPrecompileTarget.selector);
        _adapter(address(verifier));
    }

    function test_skipsTargetThatGainsCode() public {
        Erc7913SlhVerifier adapter = _adapter(NATIVE_TARGET);
        (bytes memory key, bytes32 hash, bytes memory signature) = _sample();
        vm.etch(NATIVE_TARGET, hex"00");
        vm.expectCall(NATIVE_TARGET, bytes(""), 0);
        assertEq(adapter.verify(key, hash, signature), IERC7913SignatureVerifier.verify.selector);
    }

    function _adapter(address target) private returns (Erc7913SlhVerifier) {
        return new Erc7913SlhVerifier(address(verifier), address(verifier).codehash, target);
    }

    function _sample() private view returns (bytes memory key, bytes32 hash, bytes memory signature) {
        Vector memory original = _case162();
        return (original.pk, keccak256(original.message), _signature());
    }

    // Case 162 signs a 5,746-byte message. Sign its Keccak-256 digest with the same public sample
    // key pair using deterministic Pure SLH-DSA-SHA2-128s and an empty context for ERC-7913.
    function _signature() private view returns (bytes memory) {
        return vm.parseBytes(vm.trim(vm.readFile("test/vectors/acvp/erc7913-derived.hex")));
    }

    function _mockNativeCall(bytes memory payload, bytes memory result) private {
        vm.mockCall(NATIVE_TARGET, payload, result);
        // Foundry may install stub bytecode when mocking a codeless account.
        vm.etch(NATIVE_TARGET, hex"");
    }
}
