// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {SigmaVerifier} from "../src/libraries/SigmaVerifier.sol";
import {SigmaVerifierHarness} from "../src/test/SigmaVerifierHarness.sol";

interface SigmaVerifierVm {
    function expectRevert(bytes calldata revertData) external;
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytesArray(string calldata json, string calldata key) external pure returns (bytes[] memory);
    function readFile(string calldata path) external view returns (string memory);
}

contract SigmaVerifierTest {
    SigmaVerifierVm private constant VM = SigmaVerifierVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    SigmaVerifierHarness private harness;
    string private vectorJson;

    function setUp() public {
        harness = new SigmaVerifierHarness();
        // The vector fixture is committed under test-vectors and read-only in foundry.toml.
        // forge-lint: disable-next-line(unsafe-cheatcode)
        vectorJson = VM.readFile("../test-vectors/sigma-valid.json");
    }

    function testFullSigmaProofVerifiesAgainstRustFixture() public view {
        assert(harness.verify(_modulus(), _message(), _contextHash(), _proof()));
    }

    function testChangedContextRejectsProof() public {
        bytes32 contextHash = _contextHash();

        assembly ("memory-safe") {
            contextHash := xor(contextHash, 1)
        }

        VM.expectRevert(abi.encodeWithSelector(SigmaVerifier.SigmaProofVerificationFailed.selector, 0));

        harness.verify(_modulus(), _message(), contextHash, _proof());
    }

    function testChangedResponseRejectsProof() public {
        SigmaVerifier.SigmaProof memory proof = _proof();
        _flipLastByte(proof.responses[0]);

        VM.expectRevert(abi.encodeWithSelector(SigmaVerifier.SigmaProofVerificationFailed.selector, 0));

        harness.verify(_modulus(), _message(), _contextHash(), proof);
    }

    function testChangedCommitmentRejectsProof() public {
        SigmaVerifier.SigmaProof memory proof = _proof();
        _flipLastByte(proof.auts[0]);

        VM.expectRevert(abi.encodeWithSelector(SigmaVerifier.SigmaProofVerificationFailed.selector, 0));

        harness.verify(_modulus(), _message(), _contextHash(), proof);
    }

    function testInvalidProofElementLengthRejectsProof() public {
        SigmaVerifier.SigmaProof memory proof = _proof();
        proof.responses[0] = hex"01";

        VM.expectRevert(abi.encodeWithSelector(SigmaVerifier.InvalidProofElementLength.selector, 1));

        harness.verify(_modulus(), _message(), _contextHash(), proof);
    }

    function testEvenModulusRejectsProof() public {
        bytes memory modulus = _modulus();
        modulus[255] = 0x02;

        VM.expectRevert(abi.encodeWithSelector(SigmaVerifier.InvalidModulus.selector));

        harness.verify(modulus, _message(), _contextHash(), _proof());
    }

    function testMulModMatchesEvmMulmodWithCarry() public view {
        uint256 modulus = type(uint256).max - 58;
        uint256 left = modulus - 1;
        uint256 right = modulus - 2;
        bytes memory actual = harness.mulMod(_uintValue(left), _uintValue(right), _uintValue(modulus));

        assert(_uintFromValue(actual) == mulmod(left, right, modulus));
    }

    function testMulModMatchesWideFixture() public view {
        bytes memory actual = harness.mulMod(_wideLeft(), _wideRight(), _wideModulus());

        assert(keccak256(actual) == keccak256(_wideExpected()));
    }

    function _proof() private view returns (SigmaVerifier.SigmaProof memory proof) {
        bytes[] memory auts = VM.parseJsonBytesArray(vectorJson, ".expectedAbi.auts");
        bytes[] memory responses = VM.parseJsonBytesArray(vectorJson, ".expectedAbi.responses");

        for (uint256 index = 0; index < 8; ++index) {
            proof.auts[index] = auts[index];
            proof.responses[index] = responses[index];
        }
    }

    function _modulus() private view returns (bytes memory) {
        return VM.parseJsonBytes(vectorJson, ".rsaModulus");
    }

    function _message() private view returns (bytes memory) {
        return VM.parseJsonBytes(vectorJson, ".messageRepresentative");
    }

    function _contextHash() private view returns (bytes32 value) {
        bytes memory data = VM.parseJsonBytes(vectorJson, ".contextHash");
        assert(data.length == 32);

        assembly ("memory-safe") {
            value := mload(add(data, 0x20))
        }
    }

    function _flipLastByte(bytes memory value) private pure {
        assembly ("memory-safe") {
            let lastBytePointer := add(add(value, 0x20), sub(mload(value), 1))
            mstore8(lastBytePointer, xor(byte(0, mload(lastBytePointer)), 1))
        }
    }

    function _uintValue(uint256 word) private pure returns (bytes memory value) {
        value = new bytes(256);

        assembly ("memory-safe") {
            mstore(add(value, 0x100), word)
        }
    }

    function _uintFromValue(bytes memory value) private pure returns (uint256 word) {
        assert(value.length == 256);

        assembly ("memory-safe") {
            word := mload(add(value, 0x100))
        }
    }

    function _wideModulus() private pure returns (bytes memory) {
        return
            _words(
                [uint256(0), uint256(0), uint256(0), uint256(0), uint256(0), uint256(1), uint256(0), uint256(0x3039)]
            );
    }

    function _wideLeft() private pure returns (bytes memory) {
        return _words(
            [
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0x8000000000000000000000000000000000000000000000000000000000000010),
                uint256(0x03e7)
            ]
        );
    }

    function _wideRight() private pure returns (bytes memory) {
        return _words(
            [
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0x0000000000000000000000000000000100000000000000000000000000000010),
                uint256(0x0309)
            ]
        );
    }

    function _wideExpected() private pure returns (bytes memory) {
        return _words(
            [
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0),
                uint256(0x7fffffffffffffffffffffffffffebca7ffffffffffffffffffffffffffeed37),
                uint256(0xfffffffffffffffffffffffffffcfc6fffffffffffffffffffffffffff9288bb)
            ]
        );
    }

    function _words(uint256[8] memory words) private pure returns (bytes memory value) {
        value = new bytes(256);

        for (uint256 index = 0; index < 8; ++index) {
            uint256 word = words[index];
            assembly ("memory-safe") {
                mstore(add(add(value, 0x20), mul(index, 0x20)), word)
            }
        }
    }
}
