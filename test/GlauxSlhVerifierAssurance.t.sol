// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxSlhVerifier} from "../src/GlauxSlhVerifier.sol";

contract GlauxSlhVerifierAssuranceTest is Test {
    address private constant SHA256 = address(0x02);
    uint256 private constant SEPARATOR_PC = 2045;
    bytes32 private constant RUNTIME_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;

    GlauxSlhVerifier private verifier;

    function setUp() public {
        verifier = new GlauxSlhVerifier();
    }

    function test_forsHashRejectsPrecompileRevert() public {
        _assertHashFailure(0x03, true, 32);
    }

    function test_forsHashRejectsShortReturn() public {
        _assertHashFailure(0x03, false, 31);
    }

    function test_forsHashRejectsOversizedReturn() public {
        _assertHashFailure(0x03, false, 33);
    }

    function test_forsHashRejectsEmptyReturn() public {
        _assertHashFailure(0x03, false, 0);
    }

    function test_wotsChainRejectsPrecompileRevert() public {
        _assertHashFailure(0x00, true, 32);
    }

    function test_wotsChainRejectsShortReturn() public {
        _assertHashFailure(0x00, false, 31);
    }

    function test_wotsChainRejectsOversizedReturn() public {
        _assertHashFailure(0x00, false, 33);
    }

    function test_wotsChainRejectsEmptyReturn() public {
        _assertHashFailure(0x00, false, 0);
    }

    function test_wotsChainRevertOccursAfterFors() public {
        (bytes memory input, bytes memory prefixBase) = _fixtureCall();
        (bool validCall, bytes memory verdict) = address(verifier).staticcall(input);
        assertTrue(validCall);
        assertEq(verdict, abi.encode(true));

        bytes memory forsPrefix74 = bytes.concat(prefixBase, bytes1(0x03));
        vm.mockCallRevert(SHA256, forsPrefix74, "");
        uint256 forsGas = _assertEmptyRevert(input);
        vm.clearMockedCalls();

        bytes memory wotsPrefix74 = bytes.concat(prefixBase, bytes1(0x00));
        vm.mockCallRevert(SHA256, wotsPrefix74, "");
        uint256 wotsGas = _assertEmptyRevert(input);

        assertGt(wotsGas, forsGas);
    }

    function test_p8_runtimeOpcodePurity() public view {
        bytes memory code = address(verifier).code;
        bytes memory artifact = vm.getDeployedCode("GlauxSlhVerifier.sol:GlauxSlhVerifier");
        assertEq(code, artifact);
        uint256 len = code.length;
        assertEq(len, 2058);
        assertEq(keccak256(code), RUNTIME_HASH);

        uint256 cborLen = (uint256(uint8(code[len - 2])) << 8) | uint8(code[len - 1]);
        assertEq(cborLen, 10);
        uint256 tailStart = len - 2 - cborLen;
        assertEq(tailStart, SEPARATOR_PC + 1);
        bytes memory trailer = new bytes(cborLen + 2);
        for (uint256 i = 0; i < trailer.length; ++i) {
            trailer[i] = code[tailStart + i];
        }
        assertEq(trailer, hex"a164736f6c634300081c000a");
        assertEq(code[tailStart - 1], bytes1(0xfe));
        assertTrue(_scanBody(code), "runtime opcode policy");
    }

    function test_p8_scannerRejectsMutatedBytecode() public view {
        bytes memory code = address(verifier).code;
        assertTrue(_scanBody(code));
        _assertMutationRejected(code, 4, 0x54, "SLOAD");
        _assertMutationRejected(code, 4, 0x1e, "CLZ");
        _assertMutationRejected(code, 4, 0xf1, "CALL");
        _assertMutationRejected(code, 4, 0x34, "second CALLVALUE");
        _assertMutationRejected(code, 329, 0x03, "STATICCALL target");
        // PUSH2 and PUSH3 at pc 327 absorb the target sequence but leave the bytes before STATICCALL unchanged.
        _assertMutationRejected(code, 327, 0x61, "target inside PUSH2 immediate");
        _assertMutationRejected(code, 327, 0x62, "target inside PUSH3 immediate");
        _assertMutationRejected(code, SEPARATOR_PC - 1, 0x60, "truncated PUSH");
    }

    function test_p8_scannerSkipsPushImmediate() public view {
        bytes memory code = address(verifier).code;
        assertEq(code[0], bytes1(0x60));
        code[1] = 0x54;
        assertTrue(_scanBody(code), "PUSH1 immediate");
    }

    function _fixtureCall() private view returns (bytes memory input, bytes memory prefixBase) {
        string memory json = vm.readFile("test/vectors/acvp/sigver-tg19.json");
        bytes memory pk = vm.parseJsonBytes(json, ".vectors[13].pk");
        bytes memory ctx = vm.parseJsonBytes(json, ".vectors[13].context");
        bytes memory message = vm.parseJsonBytes(json, ".vectors[13].message");
        bytes memory sig = vm.parseJsonBytes(json, ".vectors[13].signature");
        assertTrue(vm.parseJsonBool(json, ".vectors[13].testPassed"));
        assertEq(pk.length, 32);
        assertEq(ctx.length, 255);
        assertEq(message.length, 24);
        assertEq(sig.length, 7856);

        // The leading 16 bytes are the randomizer and public seed, respectively.
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes16 r = bytes16(sig);
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes16 pkSeed = bytes16(pk);
        assertNotEq(r, pkSeed);
        // The fixture length is checked above before encoding the one-byte context length.
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes32 inner = sha256(abi.encodePacked(r, pk, bytes1(0), uint8(ctx.length), ctx, message));
        bytes32 digest = sha256(abi.encodePacked(r, pkSeed, inner, bytes4(0)));
        uint64 tree = uint64((uint256(digest) >> 32) & ((1 << 54) - 1));

        input = abi.encodeCall(GlauxSlhVerifier.verifyPure, (pk, ctx, message, sig));
        prefixBase = abi.encodePacked(pkSeed, new bytes(48), bytes1(0), bytes8(tree));
    }

    function _assertHashFailure(bytes1 adrsType, bool shouldRevert, uint256 returnLength) private {
        (bytes memory input, bytes memory prefixBase) = _fixtureCall();
        bytes memory prefix = bytes.concat(prefixBase, adrsType);
        assertEq(prefix.length, 74);
        if (shouldRevert) {
            // With 32 bytes of revert data the size check passes, so only the success flag can reject the call.
            vm.mockCallRevert(SHA256, prefix, new bytes(returnLength));
        } else {
            vm.mockCall(SHA256, prefix, new bytes(returnLength));
        }
        vm.expectCall(SHA256, prefix, 1);
        _assertEmptyRevert(input);
    }

    function _assertEmptyRevert(bytes memory input) private returns (uint256 gasUsed) {
        vm.cool(address(verifier));
        uint256 beforeCall = gasleft();
        (bool ok, bytes memory ret) = address(verifier).staticcall(input);
        gasUsed = beforeCall - gasleft();
        assertFalse(ok);
        assertEq(ret.length, 0);
    }

    function _assertMutationRejected(bytes memory code, uint256 pc, bytes1 replacement, string memory reason)
        private
        pure
    {
        bytes1 original = code[pc];
        code[pc] = replacement;
        assertFalse(_scanBody(code), reason);
        code[pc] = original;
    }

    function _scanBody(bytes memory code) private pure returns (bool) {
        if (code.length < SEPARATOR_PC) return false;
        uint256 pc;
        uint256 previousPc;
        uint256 previousPreviousPc;
        uint256 staticcallCount;
        uint256 callvalueCount;
        uint256 callvaluePc;

        while (pc < SEPARATOR_PC) {
            uint8 op = uint8(code[pc]);
            uint256 nextPc = pc + 1;
            if (op >= 0x60 && op <= 0x7f) {
                nextPc += op - 0x5f;
                if (nextPc > SEPARATOR_PC) return false;
            } else if (op == 0xfa) {
                if (pc < 3 || previousPreviousPc != pc - 3 || previousPc != pc - 1) return false;
                if (code[pc - 3] != 0x60 || code[pc - 2] != 0x02 || code[pc - 1] != 0x5a) return false;
                ++staticcallCount;
            } else if (op == 0x34) {
                callvaluePc = pc;
                ++callvalueCount;
            } else if (!_allowedOpcode(op)) {
                return false;
            }
            previousPreviousPc = previousPc;
            previousPc = pc;
            pc = nextPc;
        }
        return pc == SEPARATOR_PC && staticcallCount == 3 && callvalueCount == 1 && callvaluePc == 5;
    }

    function _allowedOpcode(uint8 op) private pure returns (bool) {
        return op == 0x5f || (op >= 0x80 && op <= 0x9f) || (op >= 0x01 && op <= 0x03) || (op >= 0x10 && op <= 0x12)
            || (op >= 0x14 && op <= 0x17) || op == 0x1b || op == 0x1c || (op >= 0x35 && op <= 0x37) || op == 0x3d
            || (op >= 0x50 && op <= 0x53) || op == 0x56 || op == 0x57 || op == 0x5a || op == 0x5b || op == 0x5e
            || op == 0xf3 || op == 0xfd;
    }
}
