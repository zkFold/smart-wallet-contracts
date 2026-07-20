// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {SigmaTranscript} from "../src/libraries/SigmaTranscript.sol";
import {SigmaTranscriptHarness} from "../src/test/SigmaTranscriptHarness.sol";

interface SigmaTranscriptVm {
    function expectRevert(bytes calldata revertData) external;
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytesArray(string calldata json, string calldata key) external pure returns (bytes[] memory);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function readFile(string calldata path) external view returns (string memory);
}

contract SigmaTranscriptTest {
    SigmaTranscriptVm private constant VM = SigmaTranscriptVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant CHAIN_ID = 11_155_111;
    address private constant VERIFYING_CONTRACT = 0xc0ffee254729296a45a3885639AC7E10F9d54979;
    address private constant RECIPIENT = 0x1111111111111111111111111111111111111111;
    address private constant RELAYER = 0x2222222222222222222222222222222222222222;
    bytes32 private constant CELL_ID = 0xc31825d0916f4dbc23038fa918ae5e87c53eb1a21e62c96c31510001dd44253b;
    string private constant KID = "zkfold-test-key-2026-05-29";

    SigmaTranscriptHarness private harness;
    string private vectorJson;

    function setUp() public {
        harness = new SigmaTranscriptHarness();
        // forge-lint: disable-next-line(unsafe-cheatcode)
        vectorJson = VM.readFile("../test-vectors/sigma-valid.json");
    }

    function testVectorContextHashMatchesRustFixture() public view {
        assert(_contextHash(RECIPIENT, RELAYER, CELL_ID, CHAIN_ID, VERIFYING_CONTRACT) == _contextHashVector());
    }

    function testVectorCommitmentsHashMatchesRustFixture() public view {
        assert(harness.commitmentsHash(_auts()) == _commitmentsHashVector());
    }

    function testVectorChallengeMatchesRustFixture() public view {
        assert(harness.challenge(_contextHashVector(), _commitmentsHashVector(), 0) == _challenge(0));
    }

    function testRoundZeroChallengeBindsLaterCommitments() public view {
        bytes[8] memory auts = _auts();
        auts[7][255] = bytes1(uint8(auts[7][255]) ^ 1);

        assert(harness.challenge(_contextHashVector(), harness.commitmentsHash(auts), 0) != _challenge(0));
    }

    function testContextHashBindsRecipient() public view {
        assert(_contextHash(address(0x3333), RELAYER, CELL_ID, CHAIN_ID, VERIFYING_CONTRACT) != _contextHashVector());
    }

    function testContextHashBindsRelayer() public view {
        assert(_contextHash(RECIPIENT, address(0x4444), CELL_ID, CHAIN_ID, VERIFYING_CONTRACT) != _contextHashVector());
    }

    function testContextHashBindsCellId() public view {
        bytes32 changedCellId = bytes32(uint256(CELL_ID) ^ 1);

        assert(_contextHash(RECIPIENT, RELAYER, changedCellId, CHAIN_ID, VERIFYING_CONTRACT) != _contextHashVector());
    }

    function testContextHashBindsChainId() public view {
        assert(_contextHash(RECIPIENT, RELAYER, CELL_ID, CHAIN_ID + 1, VERIFYING_CONTRACT) != _contextHashVector());
    }

    function testContextHashBindsVerifyingContract() public view {
        assert(_contextHash(RECIPIENT, RELAYER, CELL_ID, CHAIN_ID, address(0x5555)) != _contextHashVector());
    }

    function testCommitmentsHashRejectsWrongCommitmentLength() public {
        bytes[8] memory auts = _auts();
        auts[0] = hex"01";

        VM.expectRevert(abi.encodeWithSelector(SigmaTranscript.InvalidRsaBytesLength.selector, 1));

        harness.commitmentsHash(auts);
    }

    function _contextHash(
        address recipient,
        address relayer,
        bytes32 cellId,
        uint256 chainId,
        address verifyingContract
    ) private view returns (bytes32) {
        return harness.contextHash(
            chainId, verifyingContract, cellId, recipient, relayer, bytes(KID), _modulus(), _messageRepresentative()
        );
    }

    function _modulus() private view returns (bytes memory) {
        return VM.parseJsonBytes(vectorJson, ".rsaModulus");
    }

    function _messageRepresentative() private view returns (bytes memory) {
        return VM.parseJsonBytes(vectorJson, ".messageRepresentative");
    }

    function _auts() private view returns (bytes[8] memory auts) {
        bytes[] memory parsed = VM.parseJsonBytesArray(vectorJson, ".expectedAbi.auts");

        for (uint256 index = 0; index < 8; ++index) {
            auts[index] = parsed[index];
        }
    }

    function _contextHashVector() private view returns (bytes32) {
        return _bytes32FromJson(".contextHash");
    }

    function _commitmentsHashVector() private view returns (bytes32) {
        return _bytes32FromJson(".commitmentsHash");
    }

    function _challenge(uint256 round) private view returns (uint256) {
        assert(round == 0);

        return VM.parseJsonUint(vectorJson, ".rounds[0].challenge");
    }

    function _bytes32FromJson(string memory key) private view returns (bytes32 value) {
        bytes memory data = VM.parseJsonBytes(vectorJson, key);
        assert(data.length == 32);

        assembly ("memory-safe") {
            value := mload(add(data, 0x20))
        }
    }
}
