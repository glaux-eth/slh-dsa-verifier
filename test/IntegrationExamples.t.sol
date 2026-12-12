// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxSlhVerifier} from "../src/GlauxSlhVerifier.sol";
import {ISlhDsaVerifier} from "../src/ISlhDsaVerifier.sol";
import {SafeSlhSignerExample} from "../examples/SafeSlhSignerExample.sol";
import {Eip7702SlhDelegateExample} from "../examples/Eip7702SlhDelegateExample.sol";
import {Erc7579SlhValidatorExample} from "../examples/Erc7579SlhValidatorExample.sol";
import {PrecompileFallbackExample} from "../examples/PrecompileFallbackExample.sol";

abstract contract IntegrationFixture is Test {
    string private constant VECTOR_DIR = "test/vectors/acvp/";

    struct Vector {
        bytes pk;
        bytes context;
        bytes message;
        bytes signature;
    }

    ISlhDsaVerifier internal verifier;

    function setUp() public {
        verifier = ISlhDsaVerifier(address(new GlauxSlhVerifier()));
    }

    function _readVector(string memory file, string memory path) internal view returns (Vector memory) {
        string memory json = vm.readFile(string.concat(VECTOR_DIR, file));
        return Vector({
            pk: vm.parseJsonBytes(json, string.concat(path, ".pk")),
            context: vm.parseJsonBytes(json, string.concat(path, ".context")),
            message: vm.parseJsonBytes(json, string.concat(path, ".message")),
            signature: vm.parseJsonBytes(json, string.concat(path, ".signature"))
        });
    }

    function _case162() internal view returns (Vector memory) {
        return _readVector("siggen-tg19.json", ".vectors[5]");
    }

    function _assertOriginal(Vector memory original) internal view {
        assertTrue(verifier.verifyPure(original.pk, original.context, original.message, original.signature));
    }

    function _derivedSignature(string memory key) internal view returns (bytes memory) {
        return vm.parseTomlBytes(vm.readFile(string.concat(VECTOR_DIR, "integration-derived.toml")), key);
    }

    function _flipSignatureBit(bytes memory signature) internal pure {
        signature[0] ^= 0x01;
    }
}

contract SafeExampleTest is IntegrationFixture {
    function test_safeLegacyAndModernSignatures() public {
        Vector memory original = _case162();
        _assertOriginal(original);
        SafeSlhSignerExample signer = new SafeSlhSignerExample(verifier, bytes32(original.pk));
        bytes memory preimage = bytes("Safe message example");
        bytes32 digest = keccak256(preimage);
        bytes memory signature = _derivedSignature(".safe.signature");

        assertEq(signer.isValidSignature(digest, signature), bytes4(0x1626ba7e));
        assertEq(signer.isValidSignature(preimage, signature), bytes4(0x20c13b0b));
        assertEq(signer.isValidSignature(keccak256("Different Safe message"), signature), bytes4(0xffffffff));
        assertEq(signer.isValidSignature(bytes("Different Safe message"), signature), bytes4(0xffffffff));
        assertEq(signer.isValidSignature(digest, original.signature), bytes4(0xffffffff));

        _flipSignatureBit(original.signature);
        assertEq(signer.isValidSignature(preimage, original.signature), bytes4(0xffffffff));
        _flipSignatureBit(signature);
        assertEq(signer.isValidSignature(digest, signature), bytes4(0xffffffff));
        assertEq(signer.isValidSignature(preimage, signature), bytes4(0xffffffff));
    }
}

contract Eip7702ExampleTest is IntegrationFixture {
    uint256 private constant CHAIN_ID = 31337;
    uint256 private constant EOA_KEY = 0xA11CE;
    address payable private constant RECIPIENT = payable(address(0xB0B));

    function test_delegatedSweepDomainAndReplay() public {
        vm.chainId(CHAIN_ID);
        Vector memory original = _case162();
        _assertOriginal(original);
        address eoa = vm.addr(EOA_KEY);
        Eip7702SlhDelegateExample implementation = new Eip7702SlhDelegateExample(verifier, bytes32(original.pk), eoa);
        Eip7702SlhDelegateExample delegated = Eip7702SlhDelegateExample(eoa);
        bytes memory signature = _derivedSignature(".rescue.signature");
        vm.deal(eoa, 1 ether);
        vm.deal(RECIPIENT, 0);

        vm.signAndAttachDelegation(address(implementation), EOA_KEY);
        assertEq(delegated.rescueDigest(RECIPIENT), keccak256(abi.encode(CHAIN_ID, eoa, RECIPIENT)));
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidRecipient.selector);
        delegated.sweep(payable(address(0)), signature);
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(payable(address(0xBAD)), signature);
        vm.chainId(CHAIN_ID + 1);
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(RECIPIENT, signature);
        vm.chainId(CHAIN_ID);

        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(RECIPIENT, original.signature);
        _flipSignatureBit(original.signature);
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(RECIPIENT, original.signature);
        _flipSignatureBit(signature);
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(RECIPIENT, signature);
        _flipSignatureBit(signature);
        assertEq(eoa.balance, 1 ether);
        assertEq(RECIPIENT.balance, 0);

        delegated.sweep(RECIPIENT, signature);
        assertEq(eoa.balance, 0);
        assertEq(RECIPIENT.balance, 1 ether);

        vm.deal(eoa, 2 ether);
        vm.expectRevert(Eip7702SlhDelegateExample.AlreadySwept.selector);
        delegated.sweep(RECIPIENT, signature);
        assertEq(eoa.balance, 2 ether);
        assertEq(RECIPIENT.balance, 1 ether);
    }
}

contract Erc7579ExampleTest is IntegrationFixture {
    address private constant ACCOUNT = address(0xBEEF);
    address private constant ORIGINAL_SENDER = address(0xCA11);

    function test_userOpSignatureAndAccountGates() public {
        vm.chainId(31337);
        Vector memory original = _case162();
        _assertOriginal(original);
        Erc7579SlhValidatorExample validator = new Erc7579SlhValidatorExample(verifier, bytes32(original.pk), ACCOUNT);
        bytes32 hash = keccak256("Example EntryPoint UserOp hash");
        Erc7579SlhValidatorExample.PackedUserOperation memory userOp;
        userOp.sender = ACCOUNT;
        userOp.signature = _derivedSignature(".userOp.signature");

        assertEq(validator.validateUserOp(userOp, hash), 1, "wrong caller");
        vm.startPrank(ACCOUNT);
        assertEq(validator.validateUserOp(userOp, hash), 0);
        userOp.sender = ORIGINAL_SENDER;
        assertEq(validator.validateUserOp(userOp, hash), 1, "wrong UserOp sender");
        userOp.sender = ACCOUNT;
        assertEq(validator.validateUserOp(userOp, keccak256("Different UserOp hash")), 1);

        _flipSignatureBit(userOp.signature);
        assertEq(validator.validateUserOp(userOp, hash), 1);
        userOp.signature = original.signature;
        assertEq(validator.validateUserOp(userOp, hash), 1);
        _flipSignatureBit(userOp.signature);
        assertEq(validator.validateUserOp(userOp, hash), 1);
        vm.stopPrank();
    }

    function test_erc1271SignatureAndSenderBinding() public {
        vm.chainId(31337);
        Vector memory original = _case162();
        _assertOriginal(original);
        Erc7579SlhValidatorExample validator = new Erc7579SlhValidatorExample(verifier, bytes32(original.pk), ACCOUNT);
        bytes32 hash = keccak256("Example ERC-1271 hash");
        bytes memory signature = _derivedSignature(".erc1271.signature");
        bytes4 invalid = 0xffffffff;

        assertEq(validator.isValidSignatureWithSender(ORIGINAL_SENDER, hash, signature), invalid, "wrong caller");
        vm.startPrank(ACCOUNT);
        assertEq(validator.isValidSignatureWithSender(ORIGINAL_SENDER, hash, signature), bytes4(0x1626ba7e));
        assertEq(validator.isValidSignatureWithSender(address(this), hash, signature), invalid, "wrong original sender");
        assertEq(
            validator.isValidSignatureWithSender(ORIGINAL_SENDER, keccak256("Different ERC-1271 hash"), signature),
            invalid
        );
        assertEq(validator.isValidSignatureWithSender(ORIGINAL_SENDER, hash, original.signature), invalid);
        _flipSignatureBit(original.signature);
        assertEq(validator.isValidSignatureWithSender(ORIGINAL_SENDER, hash, original.signature), invalid);
        _flipSignatureBit(signature);
        assertEq(validator.isValidSignatureWithSender(ORIGINAL_SENDER, hash, signature), invalid);
        vm.stopPrank();
    }
}

contract NativeVerifierHarness {
    ISlhDsaVerifier private immutable verifier;

    constructor(ISlhDsaVerifier verifier_) {
        verifier = verifier_;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        return abi.encode(verifier.verifyPure(input[:32], "", input[7888:], input[32:7888]));
    }
}

contract PrecompileExampleTest is IntegrationFixture {
    uint256 private constant NATIVE_GAS_LIMIT = 25_000_000;
    address private constant NATIVE_TARGET = address(0x8538);

    function test_nativeAndSolidityAgreeOnRawTransport() public {
        Vector memory vector = _case162();
        assertEq(vector.context.length, 0);
        NativeVerifierHarness harness = new NativeVerifierHarness(verifier);
        PrecompileFallbackExample nativePath =
            new PrecompileFallbackExample(verifier, address(harness), NATIVE_GAS_LIMIT);
        PrecompileFallbackExample fallbackPath = new PrecompileFallbackExample(verifier, address(0), NATIVE_GAS_LIMIT);

        vm.expectCall(address(harness), bytes.concat(vector.pk, vector.signature, vector.message), 1);
        assertTrue(_verifyWith(nativePath, vector));
        assertTrue(_verifyWith(fallbackPath, vector));
        _flipSignatureBit(vector.signature);
        vm.expectCall(address(harness), bytes.concat(vector.pk, vector.signature, vector.message), 1);
        assertFalse(_verifyWith(nativePath, vector));
        assertFalse(_verifyWith(fallbackPath, vector));
    }

    function test_unusableNativeResponseFallsBack() public {
        Vector memory vector = _case162();
        bytes memory payload = bytes.concat(vector.pk, vector.signature, vector.message);
        PrecompileFallbackExample adapter = new PrecompileFallbackExample(verifier, NATIVE_TARGET, NATIVE_GAS_LIMIT);

        vm.expectCall(NATIVE_TARGET, payload, 4);
        assertTrue(_verifyWith(adapter, vector), "empty result");
        vm.mockCallRevert(NATIVE_TARGET, payload, hex"");
        assertTrue(_verifyWith(adapter, vector), "revert");
        vm.clearMockedCalls();
        vm.mockCall(NATIVE_TARGET, payload, hex"01");
        assertTrue(_verifyWith(adapter, vector), "short result");
        vm.clearMockedCalls();
        vm.mockCall(NATIVE_TARGET, payload, abi.encode(uint256(2)));
        assertTrue(_verifyWith(adapter, vector), "invalid verdict word");
    }

    function test_nativeFalseIsFinalAndContextBypassesNative() public {
        PrecompileFallbackExample adapter = new PrecompileFallbackExample(verifier, NATIVE_TARGET, NATIVE_GAS_LIMIT);
        Vector memory emptyContext = _case162();
        _assertOriginal(emptyContext);
        bytes memory emptyPayload = bytes.concat(emptyContext.pk, emptyContext.signature, emptyContext.message);
        vm.mockCall(NATIVE_TARGET, bytes(""), abi.encode(false));
        vm.expectCall(NATIVE_TARGET, emptyPayload, 1);
        assertFalse(_verifyWith(adapter, emptyContext), "native false is final");

        Vector memory maxContext = _readVector("sigver-tg19.json", ".vectors[13]");
        assertEq(maxContext.context.length, 255);
        vm.expectCall(NATIVE_TARGET, bytes.concat(maxContext.pk, maxContext.signature, maxContext.message), 0);
        assertTrue(_verifyWith(adapter, maxContext));
        _flipSignatureBit(maxContext.signature);
        vm.expectCall(NATIVE_TARGET, bytes.concat(maxContext.pk, maxContext.signature, maxContext.message), 0);
        assertFalse(_verifyWith(adapter, maxContext));
    }

    function _verifyWith(PrecompileFallbackExample adapter, Vector memory vector) private view returns (bool) {
        return adapter.verifyPure(vector.pk, vector.context, vector.message, vector.signature);
    }
}
