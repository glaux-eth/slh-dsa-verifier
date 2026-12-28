// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxSlhVerifier} from "../src/GlauxSlhVerifier.sol";
import {ISlhDsaVerifier} from "../src/ISlhDsaVerifier.sol";
import {SafeSlhSignerExample} from "../examples/SafeSlhSignerExample.sol";
import {Eip7702SlhDelegateExample} from "../examples/Eip7702SlhDelegateExample.sol";
import {Erc7579SlhValidatorExample} from "../examples/Erc7579SlhValidatorExample.sol";
import {PrecompileFallbackExample} from "../examples/PrecompileFallbackExample.sol";
import {UnexpectedVerifierCodehash} from "../examples/VerifierCodehash.sol";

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

    // The derived signatures bind to CREATE addresses from fixed deployers at nonce 1.
    function _prankFixtureDeployer(address deployer) internal {
        vm.setNonce(deployer, 1);
        vm.prank(deployer);
    }
}

contract SafeExampleTest is IntegrationFixture {
    uint256 private constant CHAIN_ID = 31337;
    address private constant SIGNER_DEPLOYER = address(0xD3E1);

    function test_safeLegacyAndModernSignatures() public {
        vm.chainId(CHAIN_ID);
        Vector memory original = _case162();
        _assertOriginal(original);
        _prankFixtureDeployer(SIGNER_DEPLOYER);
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

    function test_rejectsCrossChainAndCrossInstanceReplay() public {
        vm.chainId(CHAIN_ID);
        bytes32 publicKey = bytes32(_case162().pk);
        _prankFixtureDeployer(SIGNER_DEPLOYER);
        SafeSlhSignerExample signer = new SafeSlhSignerExample(verifier, publicKey);
        SafeSlhSignerExample other = new SafeSlhSignerExample(verifier, publicKey);
        bytes memory preimage = bytes("Safe message example");
        bytes32 digest = keccak256(preimage);
        bytes memory signature = _derivedSignature(".safe.signature");

        assertEq(signer.isValidSignature(digest, signature), bytes4(0x1626ba7e));
        assertEq(other.isValidSignature(digest, signature), bytes4(0xffffffff));
        assertEq(other.isValidSignature(preimage, signature), bytes4(0xffffffff));

        vm.chainId(CHAIN_ID + 1);
        assertEq(signer.isValidSignature(digest, signature), bytes4(0xffffffff));
        assertEq(signer.isValidSignature(preimage, signature), bytes4(0xffffffff));
    }

    function test_rejectsWrongVerifierCodehash() public {
        vm.expectRevert(UnexpectedVerifierCodehash.selector);
        new SafeSlhSignerExample(ISlhDsaVerifier(address(this)), bytes32(0));
    }
}

contract Eip7702ExampleTest is IntegrationFixture {
    uint256 private constant CHAIN_ID = 31337;
    uint256 private constant EOA_KEY = 0xA11CE;
    address private constant IMPLEMENTATION_DEPLOYER = address(0xD3E2);
    address payable private constant RECIPIENT = payable(address(0xB0B));
    uint64 private constant DEADLINE = 1_800_000_000;

    function test_delegatedSweepDomainAndReplay() public {
        vm.chainId(CHAIN_ID);
        vm.warp(DEADLINE);
        Vector memory original = _case162();
        _assertOriginal(original);
        address payable eoa = payable(vm.addr(EOA_KEY));
        _prankFixtureDeployer(IMPLEMENTATION_DEPLOYER);
        Eip7702SlhDelegateExample implementation = new Eip7702SlhDelegateExample(verifier, bytes32(original.pk), eoa);
        Eip7702SlhDelegateExample delegated = Eip7702SlhDelegateExample(eoa);
        bytes memory signature = _derivedSignature(".rescue.signature");
        vm.deal(RECIPIENT, 0);

        vm.signAndAttachDelegation(address(implementation), EOA_KEY);
        (bool funded,) = eoa.call{value: 1 ether}("");
        assertTrue(funded);
        assertEq(delegated.SELF_IMPL(), address(implementation));
        assertEq(delegated.sweepNonce(), 0);
        assertEq(
            delegated.rescueDigest(RECIPIENT, 0, DEADLINE),
            keccak256(abi.encode(CHAIN_ID, eoa, address(implementation), RECIPIENT, uint64(0), DEADLINE))
        );
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidRecipient.selector);
        delegated.sweep(payable(address(0)), 0, DEADLINE, signature);
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(payable(address(0xBAD)), 0, DEADLINE, signature);
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(RECIPIENT, 0, DEADLINE + 1, signature);
        vm.warp(DEADLINE + 1);
        vm.expectRevert(Eip7702SlhDelegateExample.Expired.selector);
        delegated.sweep(RECIPIENT, 0, DEADLINE, signature);
        vm.warp(DEADLINE);
        vm.chainId(CHAIN_ID + 1);
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(RECIPIENT, 0, DEADLINE, signature);
        vm.chainId(CHAIN_ID);

        Eip7702SlhDelegateExample other = new Eip7702SlhDelegateExample(verifier, bytes32(original.pk), eoa);
        vm.signAndAttachDelegation(address(other), EOA_KEY);
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(RECIPIENT, 0, DEADLINE, signature);
        vm.signAndAttachDelegation(address(implementation), EOA_KEY);

        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(RECIPIENT, 0, DEADLINE, original.signature);
        _flipSignatureBit(original.signature);
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(RECIPIENT, 0, DEADLINE, original.signature);
        _flipSignatureBit(signature);
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidSignature.selector);
        delegated.sweep(RECIPIENT, 0, DEADLINE, signature);
        _flipSignatureBit(signature);
        assertEq(eoa.balance, 1 ether);
        assertEq(RECIPIENT.balance, 0);

        delegated.sweep(RECIPIENT, 0, DEADLINE, signature);
        assertEq(eoa.balance, 0);
        assertEq(RECIPIENT.balance, 1 ether);
        assertEq(delegated.sweepNonce(), 1);
        bytes32 slot =
            keccak256(abi.encode(uint256(keccak256("glaux.example.eip7702.slh.v1")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(vm.load(eoa, slot), bytes32(uint256(0x0101)));
        assertEq(vm.load(address(implementation), slot), bytes32(0));

        (funded,) = eoa.call{value: 2 ether}("");
        assertTrue(funded);
        vm.expectRevert(Eip7702SlhDelegateExample.InvalidNonce.selector);
        delegated.sweep(RECIPIENT, 0, DEADLINE, signature);
        vm.expectRevert(Eip7702SlhDelegateExample.AlreadySwept.selector);
        delegated.sweep(RECIPIENT, 1, DEADLINE, signature);
        assertEq(eoa.balance, 2 ether);
        assertEq(RECIPIENT.balance, 1 ether);
    }

    function test_rejectsWrongVerifierCodehash() public {
        vm.expectRevert(UnexpectedVerifierCodehash.selector);
        new Eip7702SlhDelegateExample(ISlhDsaVerifier(address(this)), bytes32(0), address(0));
    }
}

contract Erc7579ExampleTest is IntegrationFixture {
    address private constant ACCOUNT = address(0xBEEF);
    address private constant ORIGINAL_SENDER = address(0xCA11);

    function test_rejectsWrongVerifierCodehash() public {
        vm.expectRevert(UnexpectedVerifierCodehash.selector);
        new Erc7579SlhValidatorExample(ISlhDsaVerifier(address(this)), bytes32(0), ACCOUNT);
    }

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

contract PrecompileExampleTest is IntegrationFixture {
    uint256 private constant NATIVE_GAS_LIMIT = 25_000_000;
    address private constant NATIVE_TARGET = address(0x8538);
    address private constant MODEXP_PRECOMPILE = address(0x05);

    function test_nativeAndSolidityAgreeOnRawTransport() public {
        Vector memory vector = _case162();
        assertEq(vector.context.length, 0);
        PrecompileFallbackExample nativePath = new PrecompileFallbackExample(verifier, NATIVE_TARGET, NATIVE_GAS_LIMIT);
        PrecompileFallbackExample fallbackPath = new PrecompileFallbackExample(verifier, address(0), NATIVE_GAS_LIMIT);

        bytes memory validPayload = bytes.concat(vector.pk, vector.signature, vector.message);
        _mockNativeCall(validPayload, abi.encode(true));
        vm.expectCall(NATIVE_TARGET, validPayload, 1);
        assertTrue(_verifyWith(nativePath, vector));
        assertTrue(_verifyWith(fallbackPath, vector));
        _flipSignatureBit(vector.signature);
        bytes memory invalidPayload = bytes.concat(vector.pk, vector.signature, vector.message);
        _mockNativeCall(invalidPayload, abi.encode(false));
        vm.expectCall(NATIVE_TARGET, invalidPayload, 1);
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
        vm.etch(NATIVE_TARGET, hex"");
        assertTrue(_verifyWith(adapter, vector), "revert");
        vm.clearMockedCalls();
        _mockNativeCall(payload, hex"01");
        assertTrue(_verifyWith(adapter, vector), "short result");
        vm.clearMockedCalls();
        _mockNativeCall(payload, abi.encode(uint256(2)));
        assertTrue(_verifyWith(adapter, vector), "invalid verdict word");
    }

    function test_nativeGasExhaustionStillAllowsSolidityFallback() public {
        // MODEXP is codeless and consumes all forwarded gas on this payload's oversized length fields.
        PrecompileFallbackExample adapter = new PrecompileFallbackExample(verifier, MODEXP_PRECOMPILE, NATIVE_GAS_LIMIT);
        Vector memory vector = _case162();
        bytes memory payload = bytes.concat(vector.pk, vector.signature, vector.message);

        vm.expectCall(MODEXP_PRECOMPILE, payload, 1);
        vm.expectCall(address(verifier), bytes(""), 1);
        assertTrue(adapter.verifyPure{gas: 2_500_000}(vector.pk, vector.context, vector.message, vector.signature));
    }

    function test_skipsNativeCallBelowFallbackReserve() public {
        PrecompileFallbackExample adapter = new PrecompileFallbackExample(verifier, MODEXP_PRECOMPILE, NATIVE_GAS_LIMIT);
        Vector memory vector = _case162();

        vm.expectCall(MODEXP_PRECOMPILE, bytes(""), 0);
        vm.expectCall(address(verifier), bytes(""), 1);
        assertTrue(adapter.verifyPure{gas: 1_500_000}(vector.pk, vector.context, vector.message, vector.signature));
    }

    function test_rejectsCodeBearingTargetAtConstruction() public {
        vm.expectRevert(PrecompileFallbackExample.NonPrecompileTarget.selector);
        new PrecompileFallbackExample(verifier, address(verifier), NATIVE_GAS_LIMIT);
    }

    function test_skipsTargetThatGainsCodeAfterConstruction() public {
        PrecompileFallbackExample adapter = new PrecompileFallbackExample(verifier, NATIVE_TARGET, NATIVE_GAS_LIMIT);
        vm.etch(NATIVE_TARGET, hex"00");
        vm.expectCall(address(verifier), bytes(""), 2);
        _assertSkipsCodeBearingTarget(adapter);
    }

    function test_skipsTargetThatDelegatesAfterConstruction() public {
        uint256 delegationKey = 0xB0B;
        address target = vm.addr(delegationKey);
        PrecompileFallbackExample adapter = new PrecompileFallbackExample(verifier, target, NATIVE_GAS_LIMIT);
        vm.signAndAttachDelegation(address(verifier), delegationKey);
        assertEq(target.code.length, 23);
        _assertSkipsCodeBearingTarget(adapter);
    }

    function test_boundsNativeReturndataCopy() public {
        Vector memory vector = _case162();
        _flipSignatureBit(vector.signature);
        bytes memory payload = bytes.concat(vector.pk, vector.signature, vector.message);
        PrecompileFallbackExample adapter = new PrecompileFallbackExample(verifier, NATIVE_TARGET, NATIVE_GAS_LIMIT);
        bytes memory callData = abi.encodeCall(
            PrecompileFallbackExample.verifyPure, (vector.pk, vector.context, vector.message, vector.signature)
        );

        bytes memory shortResult = new bytes(33);
        shortResult[31] = 0x01;
        _mockNativeCall(payload, shortResult);
        vm.expectCall(NATIVE_TARGET, payload, 3);
        _measureRejectedCall(address(adapter), callData);
        uint256 shortGas = _measureRejectedCall(address(adapter), callData);

        bytes memory longResult = new bytes(64 * 1024);
        longResult[31] = 0x01;
        _mockNativeCall(payload, longResult);
        uint256 longGas = _measureRejectedCall(address(adapter), callData);
        assertApproxEqAbs(longGas, shortGas, 1000, "oversized result increases caller gas");
    }

    function test_rejectsWrongVerifierCodehash() public {
        vm.expectRevert(UnexpectedVerifierCodehash.selector);
        new PrecompileFallbackExample(ISlhDsaVerifier(address(this)), NATIVE_TARGET, NATIVE_GAS_LIMIT);
    }

    function test_nativeFalseIsFinalAndContextBypassesNative() public {
        PrecompileFallbackExample adapter = new PrecompileFallbackExample(verifier, NATIVE_TARGET, NATIVE_GAS_LIMIT);
        Vector memory emptyContext = _case162();
        _assertOriginal(emptyContext);
        bytes memory emptyPayload = bytes.concat(emptyContext.pk, emptyContext.signature, emptyContext.message);
        _mockNativeCall(bytes(""), abi.encode(false));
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

    function _mockNativeCall(bytes memory payload, bytes memory result) private {
        vm.mockCall(NATIVE_TARGET, payload, result);
        // Foundry may install stub bytecode when mocking a codeless account.
        vm.etch(NATIVE_TARGET, hex"");
    }

    function _assertSkipsCodeBearingTarget(PrecompileFallbackExample adapter) private {
        Vector memory vector = _case162();
        address target = adapter.nativeTarget();
        vm.mockCall(target, bytes(""), abi.encode(true));
        vm.expectCall(target, bytes(""), 0);
        assertTrue(_verifyWith(adapter, vector));
        _flipSignatureBit(vector.signature);
        assertFalse(_verifyWith(adapter, vector));
    }

    function _measureRejectedCall(address adapter, bytes memory input) private view returns (uint256 used) {
        uint256 beforeCall = gasleft();
        (bool success, bytes memory result) = adapter.staticcall(input);
        used = beforeCall - gasleft();
        assertTrue(success);
        assertFalse(abi.decode(result, (bool)));
    }
}
