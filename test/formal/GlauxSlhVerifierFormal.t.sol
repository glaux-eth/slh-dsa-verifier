// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";

contract WotsStepEcho {
    uint256 private immutable offset;

    constructor(uint256 offset_) {
        offset = offset_;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        assert(input.length == 102);
        uint256 start = offset;
        bytes32 word;
        assembly ("memory-safe") {
            word := calldataload(add(input.offset, start))
        }
        return abi.encode(word);
    }
}

contract GlauxSlhVerifierFormalTest is Test {
    address private constant SHA256 = address(0x02);
    bytes32 private constant RUNTIME_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;
    uint256 private constant TREE_LIMIT = 1 << 54;
    uint256 private constant LEAF_LIMIT = 512;

    GlauxSlhVerifier private verifier;
    WotsStepEcho[4] private wotsStepEchoes;

    function setUp() public {
        verifier = new GlauxSlhVerifier();
        wotsStepEchoes[0] = new WotsStepEcho(0);
        wotsStepEchoes[1] = new WotsStepEcho(32);
        wotsStepEchoes[2] = new WotsStepEcho(64);
        wotsStepEchoes[3] = new WotsStepEcho(70);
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

    /// @custom:halmos --panic-error-codes 0x01,0x11
    function check_memoryNonAliasing(uint256 p, uint256 forsI, uint256 wotsI) public pure {
        // Scratch offsets do not depend on the layer, chain step or path height.
        vm.assume(p >= 0x80 && p <= type(uint256).max - 4096);
        vm.assume(forsI < 14 && wotsI < 35);

        uint256 frameEnd = p + 4096;
        uint256 scratchEnd = p + 646;
        uint256 nodes = p + 2048;
        uint256 nodesEnd = p + 2624;
        assert(32 <= 0x40 && 32 <= p && 0x60 <= p);
        assert(p < scratchEnd && scratchEnd < nodes && nodes < nodesEnd && nodesEnd <= frameEnd);
        assert(nodes - scratchEnd == 1402);

        // Each node store overwrites the preceding store's 16-byte zero tail.
        uint256 forsNode = nodes + 16 * forsI;
        uint256 wotsNode = nodes + 16 * wotsI;
        assert(scratchEnd <= forsNode && nodes <= forsNode && forsNode + 32 <= nodesEnd);
        assert(scratchEnd <= wotsNode && nodes <= wotsNode && wotsNode + 32 <= nodesEnd);
        // The mcopy sources hold exactly 14 or 35 nodes.
        assert(forsNode + 16 <= nodes + 224 && wotsNode + 16 <= nodes + 560);
        assert(nodes + 224 <= nodesEnd && nodes + 560 <= nodesEnd);

        _assertScratchLayout(p, scratchEnd);
    }

    function check_wotsStepPreservesPrefix(bytes32 w0, bytes32 w1, bytes32 w2, bytes32 w3, bytes32 guard, uint256 j)
        public
        view
    {
        vm.assume(j < 15);
        bytes memory buf = abi.encode(w0, w1, w2, w3, guard);
        {
            // The ADRS prefix is the first 21 bytes of w2. The assumed index fits in one byte.
            // forge-lint: disable-next-line(unsafe-typecast)
            bytes21 adrsPrefix = bytes21(w2);
            // forge-lint: disable-next-line(unsafe-typecast)
            uint8 step = uint8(j);
            // The chain node spans the last ten bytes of w2 and the first six bytes of w3.
            // forge-lint: disable-next-line(unsafe-typecast)
            bytes memory expectedInput = abi.encodePacked(w0, w1, adrsPrefix, step, uint80(uint256(w2)), bytes6(w3));
            _assertWotsStepInput(buf, j, expectedInput, uint256(guard) & 3);
        }
        (bytes32 postW0, bytes32 postW1, bytes32 postW2, bytes32 postW3, bytes32 postGuard) =
            abi.decode(buf, (bytes32, bytes32, bytes32, bytes32, bytes32));

        assert(postW0 == w0 && postW1 == w1);
        uint256 prefixMask = ~uint256(0xffffffffffffffffffffff);
        assert((uint256(postW2) & prefixMask) == (uint256(w2) & prefixMask));
        assert((uint256(postW2) >> 80) & 0xff == j);
        assert(uint80(uint256(postW3)) == uint80(uint256(w3)));
        assert(postGuard == guard);
    }

    function check_wotsStoreMasksLowHalf(bytes32 outWord) public pure {
        // The 86 leading bytes place the output word at p+86.
        bytes32 node = _wotsStore(abi.encodePacked(bytes32(0), bytes32(0), bytes22(0), outWord));
        assert(node >> 128 == outWord >> 128);
        assert(uint128(uint256(node)) == 0);
    }

    /// @custom:halmos --loop 33
    function check_wotsChecksumAndCallBound(bytes16 msgDigest) public pure {
        _assertWotsBounds(msgDigest);
    }

    /// @custom:halmos --panic-error-codes 0x01,0x11
    function check_readBounds(uint256 forsI, uint256 forsJ, uint256 layer, uint256 wotsI, uint256 xmssJ) public pure {
        vm.assume(forsI < 14 && forsJ < 12 && layer < 7 && wotsI < 35 && xmssJ < 9);

        uint256 forsStart = 16;
        uint256 hypertreeStart = 2928;
        uint256 sigEnd = 7856;
        assert(0 + 16 <= 32 && 16 + 16 <= 32);
        assert(0 + 16 == forsStart && forsStart + 14 * 208 == hypertreeStart && hypertreeStart + 7 * 704 == sigEnd);

        uint256 forsKey = 16 + 208 * forsI;
        uint256 forsPath = 32 + 208 * forsI + 16 * forsJ;
        assert(forsStart <= forsKey && forsKey + 16 <= hypertreeStart);
        assert(forsStart <= forsPath && forsPath + 16 <= hypertreeStart);

        uint256 wotsNode = 2928 + 704 * layer + 16 * wotsI;
        uint256 xmssPath = 3488 + 704 * layer + 16 * xmssJ;
        assert(hypertreeStart <= wotsNode && wotsNode + 16 <= sigEnd);
        assert(hypertreeStart <= xmssPath && xmssPath + 16 <= sigEnd);
    }

    function check_nodeAtMasksTrailingBytes(bytes32 w1, bytes32 w2) public pure {
        vm.assume((w1 >> 128) == (w2 >> 128));
        bytes32 node1;
        bytes32 node2;
        assembly ("memory-safe") {
            // @formal-extract:node-at:begin src/GlauxSlhVerifier.sol:64-66
            function nodeAt(s, off) -> v {
                v := and(calldataload(add(s, off)), not(0xffffffffffffffffffffffffffffffff))
            }
            // @formal-extract:node-at:end
            // This function must be the call's entry point: w1 and w2 are read at calldata offsets 4 and 36.
            node1 := nodeAt(4, 0)
            node2 := nodeAt(4, 32)
        }
        assert(node1 == node2);
        assert(node1 >> 128 == w1 >> 128 && uint128(uint256(node1)) == 0);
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

    function test_formal_memoryNonAliasing() public pure {
        check_memoryNonAliasing(0x80, 0, 0);
        check_memoryNonAliasing(0x80, 13, 34);
        check_memoryNonAliasing(type(uint256).max - 4096, 13, 34);
    }

    function test_formal_readBounds() public pure {
        check_readBounds(0, 0, 0, 0, 0);
        check_readBounds(13, 11, 6, 34, 8);
    }

    function test_formal_nodeMasks() public view {
        bytes32 word = keccak256("node");
        check_wotsStoreMasksLowHalf(word);
        // The external call supplies the calldata words that the check reads.
        this.check_nodeAtMasksTrailingBytes(word, word | bytes32(uint256(type(uint128).max)));
    }

    function test_formal_wotsStepPreservesPrefix() public view {
        bytes32 w0 = keccak256("w0");
        bytes32 w1 = keccak256("w1");
        bytes32 w2 = keccak256("w2");
        bytes32 w3 = keccak256("w3");
        // The guard's low two bits select the echoed input window.
        for (uint256 window = 0; window < 4; ++window) {
            bytes32 guard = bytes32(type(uint256).max - 3 + window);
            check_wotsStepPreservesPrefix(w0, w1, w2, w3, guard, 0);
            check_wotsStepPreservesPrefix(w0, w1, w2, w3, guard, 14);
        }
    }

    function test_formal_wotsStepExactOverlap() public view {
        bytes memory prefix =
            hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f5051525354";
        bytes16 node = hex"565758595a5b5c5d5e5f606162636465";
        bytes memory suffix = hex"767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
        bytes memory buf = abi.encodePacked(prefix, hex"55", node, hex"666768696a6b6c6d6e6f707172737475", suffix);
        bytes32 digest = sha256(abi.encodePacked(prefix, hex"0e", node));

        _wotsStep(buf, 14);
        assertEq(buf, abi.encodePacked(prefix, hex"0e", digest, suffix));

        assertEq(_wotsStore(buf), (digest >> 128) << 128);
    }

    function test_formal_wotsChecksumAndCallBound() public pure {
        assertEq(_assertWotsBounds(bytes16(0)), 510);
        assertEq(_assertWotsBounds(bytes16(type(uint128).max)), 45);
    }

    function test_formal_trailingBytesIgnored() public view {
        assert(address(verifier).codehash == RUNTIME_HASH);
        string memory json = vm.readFile("test/vectors/acvp/sigver-tg19.json");
        bytes memory pk = vm.parseJsonBytes(json, ".vectors[13].pk");
        bytes memory ctx = vm.parseJsonBytes(json, ".vectors[13].context");
        bytes memory message = vm.parseJsonBytes(json, ".vectors[13].message");
        bytes memory sig = vm.parseJsonBytes(json, ".vectors[13].signature");
        assertEq(pk.length, 32);
        assertEq(sig.length, 7856);
        bytes memory input = abi.encodeCall(GlauxSlhVerifier.verifyPure, (pk, ctx, message, sig));

        // Replace the signature's 16 padding bytes and extend the trailer to a full word.
        bytes memory afterSig = bytes.concat(input, bytes16(0));
        uint256 sigEnd = input.length - 16;
        assembly ("memory-safe") {
            mstore(add(add(afterSig, 32), sigEnd), not(0))
        }
        _assertValidCall(afterSig);

        // Point the public key's ABI head at a new tail, followed immediately by the trailer.
        uint256 pkOffset = input.length - 4;
        bytes memory afterPk = abi.encodePacked(input, pk.length, pk, bytes32(type(uint256).max));
        assembly ("memory-safe") {
            mstore(add(add(afterPk, 32), 4), pkOffset)
        }
        _assertValidCall(afterPk);
    }

    function _wotsStep(bytes memory buf, uint256 j) private view {
        // The EVM copies the 102-byte input before writing 32 bytes at [p+86, p+118).
        // The low half at [p+102, p+118) is past the next input and cleared by the line 130 mask.
        assembly ("memory-safe") {
            let p := add(buf, 32)
            // @formal-extract:wots-step-precompile:begin src/GlauxSlhVerifier.sol:122-128
            mstore8(add(p, 85), j)
            // SHA reads 102 bytes, ending with the 16-byte chain node.
            // Its 32-byte output replaces that node in place. The lower
            // 16 output bytes lie beyond the next hash input and are
            // deliberately ignored, preserving FIPS 205 truncation.
            if iszero(staticcall(gas(), 2, p, 102, add(p, 86), 32)) { revert(0, 0) }
            if iszero(eq(returndatasize(), 32)) { revert(0, 0) }
            // @formal-extract:wots-step-precompile:end
        }
    }

    function _assertWotsStepInput(bytes memory buf, uint256 j, bytes memory expectedInput, uint256 window)
        private
        view
    {
        // The guard is independent of the call input. Its four cases cover all 102 bytes.
        address target;
        uint256 offset;
        if (window == 0) {
            target = address(wotsStepEchoes[0]);
        } else if (window == 1) {
            target = address(wotsStepEchoes[1]);
            offset = 32;
        } else if (window == 2) {
            target = address(wotsStepEchoes[2]);
            offset = 64;
        } else {
            target = address(wotsStepEchoes[3]);
            offset = 70;
        }
        assembly ("memory-safe") {
            let p := add(buf, 32)
            // @formal-extract:wots-step:begin src/GlauxSlhVerifier.sol:122-128 subst=2->target
            mstore8(add(p, 85), j)
            // SHA reads 102 bytes, ending with the 16-byte chain node.
            // Its 32-byte output replaces that node in place. The lower
            // 16 output bytes lie beyond the next hash input and are
            // deliberately ignored, preserving FIPS 205 truncation.
            if iszero(staticcall(gas(), target, p, 102, add(p, 86), 32)) { revert(0, 0) }
            if iszero(eq(returndatasize(), 32)) { revert(0, 0) }
            // @formal-extract:wots-step:end
        }
        bytes32 echoedWord;
        bytes32 expectedWord;
        assembly ("memory-safe") {
            echoedWord := mload(add(add(buf, 32), 86))
            expectedWord := mload(add(add(expectedInput, 32), offset))
        }
        assert(echoedWord == expectedWord);
    }

    function _wotsStore(bytes memory buf) private pure returns (bytes32 node) {
        bytes memory nodeBuffer = new bytes(32);
        assembly ("memory-safe") {
            let p := add(buf, 32)
            let nodes := add(nodeBuffer, 32)
            // The first slot is enough here. The memory check covers every slot offset.
            let i := 0
            // @formal-extract:wots-store:begin src/GlauxSlhVerifier.sol:130-130
            mstore(add(nodes, mul(i, 16)), and(mload(add(p, 86)), not(0xffffffffffffffffffffffffffffffff)))
            // @formal-extract:wots-store:end
            node := mload(nodes)
        }
    }

    function _assertScratchLayout(uint256 p, uint256 scratchEnd) private pure {
        uint256 adrs = p + 64;
        uint256 firstNode = p + 86;
        uint256 secondNode = p + 102;

        // The zero stores at p+16 and p+48 clear the seed store's tail and leave no gap before ADRS.
        // The last one ends inside the 22 ADRS bytes, which are written before the first tree hash.
        assert(p + 32 <= p + 48 && (p + 16) + 32 == p + 48);
        assert(adrs <= (p + 48) + 32 && (p + 48) + 32 <= adrs + 22);

        // Node writes replace the ADRS store's ten-byte tail.
        assert(adrs + 22 == firstNode && adrs + 32 <= firstNode + 16);

        // The chain byte is the last ADRS byte. The 32-byte output begins at the node.
        assert(adrs < p + 85 && (p + 85) + 1 == firstNode && firstNode + 32 <= scratchEnd);

        // The second path store replaces the first store's zero tail.
        assert(firstNode + 16 == secondNode && secondNode + 32 <= scratchEnd);

        // Hash inputs end after one node, two nodes, or the 14 or 35 nodes copied by mcopy.
        assert(p + 102 == firstNode + 16 && p + 118 == secondNode + 16);
        assert(firstNode + 14 * 16 <= scratchEnd && firstNode + 35 * 16 == scratchEnd);
    }

    function _assertValidCall(bytes memory input) private view {
        (bool ok, bytes memory ret) = address(verifier).staticcall(input);
        assert(ok && ret.length == 32 && abi.decode(ret, (bool)));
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
