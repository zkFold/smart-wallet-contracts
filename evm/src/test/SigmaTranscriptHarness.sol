// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {SigmaTranscript} from "../libraries/SigmaTranscript.sol";

contract SigmaTranscriptHarness {
    function contextHash(
        uint256 chainId,
        address verifyingContract,
        bytes32 cellId,
        address recipient,
        address relayer,
        bytes memory kid,
        bytes memory modulus,
        bytes memory message
    ) external pure returns (bytes32) {
        return SigmaTranscript.contextHash(
            chainId, verifyingContract, cellId, recipient, relayer, keccak256(kid), modulus, message
        );
    }

    function commitmentsHash(bytes[8] memory commitments) external pure returns (bytes32) {
        return SigmaTranscript.commitmentsHash(commitments);
    }

    function challenge(bytes32 contextHash_, bytes32 commitmentsHash_, uint8 round) external pure returns (uint256) {
        return SigmaTranscript.challenge(contextHash_, commitmentsHash_, round);
    }
}

