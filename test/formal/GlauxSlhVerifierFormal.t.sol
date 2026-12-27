// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";

contract GlauxSlhVerifierFormalTest is Test {
    address private constant SHA256 = address(0x02);
    bytes32 private constant RUNTIME_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;
    uint256 private constant TREE_LIMIT = 1 << 54;
    uint256 private constant LEAF_LIMIT = 512;

    GlauxSlhVerifier private verifier;

    function setUp() public {
        verifier = new GlauxSlhVerifier();
    }

    /// @custom:halmos --array-lengths pk={0,31,32,33},ctx={0,255,256},m={0,24},sig={0,7855,7856,7857}
    function check_rejectsBadLengths(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        public
        view
    {
        vm.assume(pk.length != 32 || sig.length != 7856 || ctx.length > 255);
        _assertBadLengths(pk, ctx, m, sig);
    }

    /// @custom:halmos --loop 10 --array-lengths ctx1={0,1,255,256},ctx2={0,1,255,256},m1={0,1,24},m2={0,1,24}
    function check_domainFramingInjective(
        bytes calldata ctx1,
        bytes calldata m1,
        bytes calldata ctx2,
        bytes calldata m2
    ) public pure {
        vm.assume(ctx1.length <= 255 && ctx2.length <= 255);
        _assertDomainFraming(ctx1, m1, ctx2, m2);
    }

    function check_adrsNonOverlapping(uint8 layer, uint64 tree, uint8 typ, uint32 leaf, uint32 chain, uint32 hashIdx)
        public
        pure
    {
        vm.assume(tree < TREE_LIMIT && leaf < LEAF_LIMIT);
        _assertAdrsPacking(layer, tree, typ, leaf, chain, hashIdx);
    }

    /// @custom:halmos --loop 33
    function check_wotsChecksumAndCallBound(bytes16 msgDigest) public pure {
        _assertWotsBounds(msgDigest);
    }

    function test_formal_rejectsBadLengths() public {
        // An all-zero signature is invalid anyway. Zero hash calls proves that the length guard rejects it.
        vm.expectCall(SHA256, bytes(""), 0);
        bytes memory pk = new bytes(32);
        bytes memory ctx = new bytes(255);
        bytes memory sig = new bytes(7856);
        _assertBadLengths(new bytes(31), ctx, "", sig);
        _assertBadLengths(new bytes(33), ctx, "", sig);
        _assertBadLengths(pk, ctx, "", new bytes(7855));
        _assertBadLengths(pk, ctx, "", new bytes(7857));
        _assertBadLengths(pk, new bytes(256), "", sig);
        _assertBadLengths("", "", "", "");
    }

    function test_formal_domainFramingInjective() public pure {
        assertTrue(_assertDomainFraming("", "", "", ""));
        bytes memory ctx = new bytes(255);
        ctx[254] = 0xa1;
        assertTrue(_assertDomainFraming(ctx, hex"b2", ctx, hex"b2"));
        assertFalse(_assertDomainFraming(ctx, hex"b2", ctx, hex"b3"));
        assertFalse(_assertDomainFraming(hex"a1", hex"b2", "", hex"a1b2"));
    }

    function test_formal_adrsNonOverlapping() public pure {
        _assertAdrsPacking(0, 0, 0, 0, 0, 0);
        _assertAdrsPacking(type(uint8).max, (1 << 54) - 1, type(uint8).max, 511, type(uint32).max, type(uint32).max);
    }

    function test_formal_wotsChecksumAndCallBound() public pure {
        assertEq(_assertWotsBounds(bytes16(0)), 510);
        assertEq(_assertWotsBounds(bytes16(type(uint128).max)), 45);
    }

    function _assertBadLengths(bytes memory pk, bytes memory ctx, bytes memory m, bytes memory sig) private view {
        assert(address(verifier).codehash == RUNTIME_HASH);
        (bool ok, bytes memory ret) =
            address(verifier).staticcall(abi.encodeCall(GlauxSlhVerifier.verifyPure, (pk, ctx, m, sig)));
        // Invalid lengths return false. A revert would violate the documented behavior.
        assert(ok);
        assert(ret.length == 32 && abi.decode(ret, (uint256)) == 0);
    }

    function _assertDomainFraming(bytes memory ctx1, bytes memory m1, bytes memory ctx2, bytes memory m2)
        private
        pure
        returns (bool equal)
    {
        assert(ctx1.length <= 255 && ctx2.length <= 255);
        // The context lengths fit in one byte under the assertion above.
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes memory frame1 = bytes.concat(bytes1(0), bytes1(uint8(ctx1.length)), ctx1, m1);
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes memory frame2 = bytes.concat(bytes1(0), bytes1(uint8(ctx2.length)), ctx2, m2);
        equal = _equalBytes(frame1, frame2);
        if (equal) {
            assert(keccak256(ctx1) == keccak256(ctx2));
            assert(keccak256(m1) == keccak256(m2));
        }
    }

    function _equalBytes(bytes memory a, bytes memory b) private pure returns (bool) {
        if (a.length != b.length) return false;
        for (uint256 i = 0; i < a.length; i += 32) {
            uint256 remaining = a.length - i;
            uint256 shift = remaining < 32 ? 8 * (32 - remaining) : 0;
            uint256 wordA;
            uint256 wordB;
            assembly ("memory-safe") {
                wordA := shr(shift, mload(add(add(a, 32), i)))
                wordB := shr(shift, mload(add(add(b, 32), i)))
            }
            if (wordA != wordB) return false;
        }
        return true;
    }

    function _assertAdrsPacking(uint8 layer, uint64 tree, uint8 typ, uint32 leaf, uint32 chain, uint32 hashIdx)
        private
        pure
    {
        assert(tree < TREE_LIMIT && leaf < LEAF_LIMIT);
        uint176 layerField = uint176(layer) << 168;
        uint176 treeField = uint176(tree) << 104;
        uint176 typeField = uint176(typ) << 96;
        uint176 leafField = uint176(leaf) << 64;
        uint176 chainField = uint176(chain) << 32;
        uint176 packed = layerField | treeField | typeField | leafField | chainField | uint176(hashIdx);

        assert(packed == layerField + treeField + typeField + leafField + chainField + uint176(hashIdx));
        assert(packed >> 168 == layer);
        assert((packed >> 104) & type(uint64).max == tree);
        assert((packed >> 96) & type(uint8).max == typ);
        assert((packed >> 64) & type(uint32).max == leaf);
        assert((packed >> 32) & type(uint32).max == chain);
        assert(packed & type(uint32).max == hashIdx);
    }

    function _assertWotsBounds(bytes16 msgDigest) private pure returns (uint256 steps) {
        uint256 digits = uint128(msgDigest);
        uint256 csum;
        for (uint256 i = 0; i < 32; ++i) {
            csum += 15 - ((digits >> (124 - 4 * i)) & 15);
        }
        assert(csum <= 480);

        uint256 high = csum >> 8;
        uint256 mid = (csum >> 4) & 15;
        uint256 low = csum & 15;
        // The first 32 chains contribute the checksum. The last three use its base-16 digits.
        steps = csum + (15 - high) + (15 - mid) + (15 - low);
        assert(steps >= 45 && steps <= 510);

        // Two H_msg calls, 14 FORS paths with 13 calls each, and one FORS compression.
        // Each of the seven layers adds a WOTS+ compression and nine XMSS path calls.
        assert(2 + 183 + 7 * (steps + 1 + 9) <= 3825);
    }
}
