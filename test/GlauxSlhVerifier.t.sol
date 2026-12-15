// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxSlhVerifier} from "../src/GlauxSlhVerifier.sol";
import {ISlhDsaVerifier} from "../src/ISlhDsaVerifier.sol";

contract SlhDsaInternalHarness is GlauxSlhVerifier {
    function verifyInternal(bytes calldata pk, bytes calldata mPrime, bytes calldata sig) external view returns (bool) {
        return _verifyInternal(pk, mPrime, sig);
    }
}

contract GlauxSlhVerifierTest is Test {
    string private constant VECTOR_DIR = "test/vectors/acvp/";
    string private constant PURE_FILE = "sigver-tg19.json";
    string private constant ARTIFACT = "GlauxSlhVerifier.sol:GlauxSlhVerifier";
    uint256 private constant MAX_CONTEXT_VECTOR = 13;

    struct Vector {
        bytes pk;
        bytes ctx;
        bytes message;
        bytes sig;
    }

    ISlhDsaVerifier private verifier;

    function setUp() public {
        verifier = ISlhDsaVerifier(address(new GlauxSlhVerifier()));
    }

    function test_acvpPure() public view {
        string memory json = _readGroup(PURE_FILE);
        uint256 accepted;
        for (uint256 i = 0; i < 14; ++i) {
            uint256 checkpoint = _freeMemoryPointer();
            string memory path = _vectorPath(i);
            bool verdict = _verify(_readVector(json, path));
            assertEq(verdict, vm.parseJsonBool(json, string.concat(path, ".testPassed")), path);
            if (verdict) ++accepted;
            _restoreMemoryPointer(checkpoint);
        }
        assertEq(accepted, 2);
    }

    function test_acvpPreHashDomainSeparation() public {
        _assertSeparateDomain("sigver-tg20.json");
    }

    function test_acvpInternalDomainSeparation() public {
        _assertSeparateDomain("sigver-tg31.json");
    }

    function test_rejectsWrongLengths() public view {
        Vector memory v = _validVector();
        assertTrue(_verify(v));

        bytes memory shortKey = new bytes(31);
        bytes memory shortSig = new bytes(7855);
        for (uint256 i = 0; i < shortKey.length; ++i) {
            shortKey[i] = v.pk[i];
        }
        for (uint256 i = 0; i < shortSig.length; ++i) {
            shortSig[i] = v.sig[i];
        }

        assertFalse(verifier.verifyPure(shortKey, v.ctx, v.message, v.sig), "31-byte key");
        assertFalse(verifier.verifyPure(bytes.concat(v.pk, hex"00"), v.ctx, v.message, v.sig), "33-byte key");
        assertFalse(verifier.verifyPure(v.pk, v.ctx, v.message, shortSig), "7855-byte signature");
        assertFalse(verifier.verifyPure(v.pk, v.ctx, v.message, bytes.concat(v.sig, hex"00")), "7857-byte signature");
        assertFalse(verifier.verifyPure(v.pk, bytes.concat(v.ctx, hex"00"), v.message, v.sig), "256-byte context");
    }

    function test_acceptsMaxContextAndRejectsBitFlips() public view {
        Vector memory v = _validVector();
        assertEq(v.ctx.length, 255);
        assertTrue(_verify(v));

        _flipFirstBit(v.message);
        assertFalse(_verify(v), "message bit flip");
        _flipFirstBit(v.message);
        _flipFirstBit(v.ctx);
        assertFalse(_verify(v), "context bit flip");
        _flipFirstBit(v.ctx);
        _flipFirstBit(v.pk);
        assertFalse(_verify(v), "key bit flip");
        _flipFirstBit(v.pk);
        _flipFirstBit(v.sig);
        assertFalse(_verify(v), "signature bit flip");
    }

    function test_rejectsBitFlipsInForsHypertreeAndPublicKeyRoot() public view {
        Vector memory v = _validVector();
        assertTrue(_verify(v));

        v.sig[16] ^= 0x01;
        assertFalse(_verify(v), "FORS bit flip");
        v.sig[16] ^= 0x01;
        v.sig[2928] ^= 0x01;
        assertFalse(_verify(v), "hypertree bit flip");
        v.sig[2928] ^= 0x01;
        v.sig[7855] ^= 0x01;
        assertFalse(_verify(v), "last signature byte bit flip");
        v.sig[7855] ^= 0x01;
        v.pk[16] ^= 0x01;
        assertFalse(_verify(v), "PK.root bit flip");
    }

    function testFuzz_rejectsSingleBitFlipsInSignatureAndKey(uint16 signatureBit, uint8 keyBit) public view {
        Vector memory v = _validVector();
        uint256 bit = bound(signatureBit, 0, v.sig.length * 8 - 1);
        bytes1 mask = bytes1(uint8(2 ** (bit % 8)));
        v.sig[bit / 8] ^= mask;
        assertFalse(_verify(v), "signature bit flip");
        v.sig[bit / 8] ^= mask;
        v.pk[keyBit / 8] ^= bytes1(uint8(2 ** (keyBit % 8)));
        assertFalse(_verify(v), "public key bit flip");
    }

    function test_revertsOnSha256PrecompileFailure() public {
        Vector memory v = _validVector();
        assertTrue(_verify(v));
        vm.mockCallRevert(address(0x02), bytes(""), bytes(""));
        vm.expectRevert(GlauxSlhVerifier.Sha256PrecompileFailed.selector);
        _verify(v);
    }

    function test_revertsOnShortSha256Result() public {
        Vector memory v = _validVector();
        assertTrue(_verify(v));
        vm.mockCall(address(0x02), bytes(""), new bytes(31));
        vm.expectRevert(GlauxSlhVerifier.Sha256PrecompileFailed.selector);
        _verify(v);
    }

    function test_outOfGasSubcallReturnsNoVerdict() public view {
        Vector memory v = _validVector();
        assertTrue(_verify(v));
        bytes memory input = abi.encodeCall(ISlhDsaVerifier.verifyPure, (v.pk, v.ctx, v.message, v.sig));
        (bool success, bytes memory result) = address(verifier).staticcall{gas: 100_000}(input);
        assertFalse(success);
        assertEq(result.length, 0);
    }

    function test_artifactParity() public view {
        bytes memory runtime = vm.getDeployedCode(ARTIFACT);
        assertEq(runtime.length, 2058);
        assertEq(keccak256(runtime), 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039);

        bytes memory initcode = vm.getCode(ARTIFACT);
        assertEq(initcode.length, 2086);
        assertEq(keccak256(initcode), 0x5dd33a37df505e72331e54c5802107c09b5c865840d23e89fcf3ec75cd8b228c);
    }

    // CLZ (EIP-7939, opcode 0x1e) is valid only from Osaka. The probe proves which fork executes the tests.
    function test_executionHardfork() public {
        bool expectOsaka = keccak256(bytes(vm.envOr("FOUNDRY_CONFIG", string("")))) == keccak256("foundry.osaka.toml");
        address probe = address(0xC1A2);
        // PUSH1 1, CLZ, PUSH0, MSTORE, PUSH1 32, PUSH0, RETURN
        vm.etch(probe, hex"60011e5f5260205ff3");
        (bool success, bytes memory result) = probe.staticcall("");
        assertEq(success, expectOsaka, "execution hardfork");
        if (success) assertEq(abi.decode(result, (uint256)), 255);
    }

    function test_gasMeasurements() public {
        string memory json = _readGroup(PURE_FILE);
        Vector memory valid = _readVector(json, _vectorPath(MAX_CONTEXT_VECTOR));
        Vector memory invalid = _readVector(json, _vectorPath(0));
        uint256 beforeCall = gasleft();
        bool validVerdict = _verify(valid);
        uint256 validGas = beforeCall - gasleft();
        beforeCall = gasleft();
        bool invalidVerdict = _verify(invalid);
        uint256 invalidGas = beforeCall - gasleft();

        assertTrue(validVerdict);
        assertFalse(invalidVerdict);
        emit log_named_uint("Valid Pure vector call gas", validGas);
        emit log_named_uint("Invalid Pure vector call gas", invalidGas);
    }

    function _assertSeparateDomain(string memory file) private {
        string memory json = _readGroup(file);
        SlhDsaInternalHarness harness = new SlhDsaInternalHarness();
        uint256 validInOwnDomain;
        for (uint256 i = 0; i < 14; ++i) {
            uint256 checkpoint = _freeMemoryPointer();
            string memory path = _vectorPath(i);
            Vector memory v = _readVector(json, path);
            if (vm.parseJsonBool(json, string.concat(path, ".testPassed"))) {
                bytes memory mPrime = vm.parseJsonBytes(json, string.concat(path, ".mPrime"));
                assertTrue(harness.verifyInternal(v.pk, mPrime, v.sig), path);
                ++validInOwnDomain;
            }
            assertFalse(_verify(v), path);
            _restoreMemoryPointer(checkpoint);
        }
        assertEq(validInOwnDomain, 2);
    }

    function _readGroup(string memory file) private view returns (string memory json) {
        json = vm.readFile(string.concat(VECTOR_DIR, file));
        assertEq(vm.parseJsonUint(json, ".count"), 14);
        assertFalse(vm.keyExistsJson(json, ".vectors[14]"));
    }

    function _validVector() private view returns (Vector memory) {
        return _readVector(_readGroup(PURE_FILE), _vectorPath(MAX_CONTEXT_VECTOR));
    }

    function _vectorPath(uint256 index) private pure returns (string memory) {
        return string.concat(".vectors[", vm.toString(index), "]");
    }

    function _readVector(string memory json, string memory path) private pure returns (Vector memory v) {
        v.pk = vm.parseJsonBytes(json, string.concat(path, ".pk"));
        v.ctx = vm.parseJsonBytes(json, string.concat(path, ".context"));
        v.message = vm.parseJsonBytes(json, string.concat(path, ".message"));
        v.sig = vm.parseJsonBytes(json, string.concat(path, ".signature"));
    }

    function _verify(Vector memory v) private view returns (bool) {
        return verifier.verifyPure(v.pk, v.ctx, v.message, v.sig);
    }

    function _flipFirstBit(bytes memory value) private pure {
        value[0] ^= bytes1(uint8(1));
    }

    // The JSON string and loop state survive each checkpoint. Per-vector allocations are reused.
    function _freeMemoryPointer() private pure returns (uint256 pointer) {
        assembly ("memory-safe") {
            pointer := mload(0x40)
        }
    }

    function _restoreMemoryPointer(uint256 pointer) private pure {
        assembly {
            mstore(0x40, pointer)
        }
    }
}
