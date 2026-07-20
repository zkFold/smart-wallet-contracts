// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {SigmaVerifier} from "../libraries/SigmaVerifier.sol";

contract SigmaVerifierHarness {
    function verify(
        bytes memory modulus,
        bytes memory message,
        bytes32 contextHash,
        SigmaVerifier.SigmaProof memory proof
    ) external view returns (bool) {
        return SigmaVerifier.verify(modulus, message, contextHash, proof);
    }

    function modExp(bytes memory base, uint256 exponent, bytes memory modulus) external view returns (bytes memory) {
        return SigmaVerifier.modExpForTest(base, exponent, modulus);
    }

    function mulMod(bytes memory left, bytes memory right, bytes memory modulus) external view returns (bytes memory) {
        return SigmaVerifier.mulModForTest(left, right, modulus);
    }
}

