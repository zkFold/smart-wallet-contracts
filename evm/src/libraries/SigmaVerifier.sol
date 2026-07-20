// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {SigmaTranscript} from "./SigmaTranscript.sol";

library SigmaVerifier {
    error InvalidProofElementLength(uint256 actual);
    error InvalidProofElement();
    error InvalidModulus();
    error ModExpFailed();
    error SigmaProofVerificationFailed(uint256 round);

    uint8 internal constant ROUNDS = 8;
    uint256 internal constant RSA_BYTES = 256;
    uint256 internal constant RSA_EXPONENT = 65_537;
    uint256 internal constant PROOF_BYTES = 16 * RSA_BYTES;

    struct SigmaProof {
        bytes[8] auts;
        bytes[8] responses;
    }

    function verify(bytes memory modulus, bytes memory message, bytes32 contextHash, SigmaProof memory proof)
        internal
        view
        returns (bool)
    {
        _validateModulus(modulus);
        _validateProofElement(modulus, message);

        bytes32 commitmentsHash = SigmaTranscript.commitmentsHash(proof.auts);

        for (uint8 round = 0; round < ROUNDS; ++round) {
            bytes memory aut = proof.auts[round];
            bytes memory response = proof.responses[round];

            _validateProofElement(modulus, aut);
            _validateProofElement(modulus, response);

            uint256 roundChallenge = SigmaTranscript.challenge(contextHash, commitmentsHash, round);
            bytes memory lhs = _modExp(response, RSA_EXPONENT, modulus);
            bytes memory messagePower = _modExp(message, roundChallenge, modulus);
            bytes memory rhs = _mulMod(aut, messagePower, modulus);

            if (!_equal(lhs, rhs)) {
                revert SigmaProofVerificationFailed(round);
            }
        }

        return true;
    }

    function verifyBlob(bytes memory modulus, bytes memory message, bytes32 contextHash, bytes calldata proof)
        internal
        view
        returns (bool)
    {
        if (proof.length != PROOF_BYTES) {
            revert InvalidProofElementLength(proof.length);
        }

        _validateModulus(modulus);
        _validateProofElement(modulus, message);

        bytes32 commitmentsHash = SigmaTranscript.commitmentsHashBlob(proof);

        for (uint8 round = 0; round < ROUNDS; ++round) {
            uint256 roundChallenge = SigmaTranscript.challenge(contextHash, commitmentsHash, round);
            _verifyBlobRound(
                modulus,
                message,
                proof,
                uint256(round) * RSA_BYTES,
                (ROUNDS + uint256(round)) * RSA_BYTES,
                roundChallenge,
                round
            );
        }

        return true;
    }

    function _verifyBlobRound(
        bytes memory modulus,
        bytes memory message,
        bytes calldata proof,
        uint256 autOffset,
        uint256 responseOffset,
        uint256 roundChallenge,
        uint8 round
    ) private view {
        _validateProofElementBlob(modulus, proof, autOffset);
        _validateProofElementBlob(modulus, proof, responseOffset);

        bytes memory lhs = _modExpBlob(proof, responseOffset, RSA_EXPONENT, modulus);
        bytes memory messagePower = _modExp(message, roundChallenge, modulus);
        bytes memory rhs = _mulModBlobMemory(proof, autOffset, messagePower, modulus);

        if (!_equal(lhs, rhs)) {
            revert SigmaProofVerificationFailed(round);
        }
    }

    function modExpForTest(bytes memory base, uint256 exponent, bytes memory modulus)
        internal
        view
        returns (bytes memory)
    {
        _validateRsaBytes(base);
        _validateModulus(modulus);
        return _modExp(base, exponent, modulus);
    }

    function mulModForTest(bytes memory left, bytes memory right, bytes memory modulus)
        internal
        view
        returns (bytes memory)
    {
        _validateRsaBytes(left);
        _validateRsaBytes(right);
        _validateModulus(modulus);
        return _mulMod(left, right, modulus);
    }

    function _validateModulus(bytes memory modulus) private pure {
        _validateRsaBytes(modulus);

        if ((uint8(modulus[RSA_BYTES - 1]) & 1) == 0) {
            revert InvalidModulus();
        }
    }

    function _validateProofElement(bytes memory modulus, bytes memory value) private pure {
        _validateRsaBytes(value);

        if (_isZero(value) || _compare(value, modulus) >= 0) {
            revert InvalidProofElement();
        }
    }

    function _validateProofElementBlob(bytes memory modulus, bytes calldata proof, uint256 offset) private pure {
        if (_isZeroBlob(proof, offset) || _compareBlobMemory(proof, offset, modulus) >= 0) {
            revert InvalidProofElement();
        }
    }

    function _validateRsaBytes(bytes memory value) private pure {
        if (value.length != RSA_BYTES) {
            revert InvalidProofElementLength(value.length);
        }
    }

    function _modExp(bytes memory base, uint256 exponent, bytes memory modulus)
        private
        view
        returns (bytes memory result)
    {
        result = new bytes(RSA_BYTES);
        bool success;

        assembly ("memory-safe") {
            // EIP-198 input layout: baseLen || expLen || modLen || 256-byte base || 32-byte exponent || modulus.
            let input := mload(0x40)
            mstore(input, RSA_BYTES)
            mstore(add(input, 0x20), 0x20)
            mstore(add(input, 0x40), RSA_BYTES)
            mstore(add(input, 0x60), mload(add(base, 0x20)))
            mstore(add(input, 0x80), mload(add(base, 0x40)))
            mstore(add(input, 0xa0), mload(add(base, 0x60)))
            mstore(add(input, 0xc0), mload(add(base, 0x80)))
            mstore(add(input, 0xe0), mload(add(base, 0xa0)))
            mstore(add(input, 0x100), mload(add(base, 0xc0)))
            mstore(add(input, 0x120), mload(add(base, 0xe0)))
            mstore(add(input, 0x140), mload(add(base, 0x100)))
            mstore(add(input, 0x160), exponent)
            mstore(add(input, 0x180), mload(add(modulus, 0x20)))
            mstore(add(input, 0x1a0), mload(add(modulus, 0x40)))
            mstore(add(input, 0x1c0), mload(add(modulus, 0x60)))
            mstore(add(input, 0x1e0), mload(add(modulus, 0x80)))
            mstore(add(input, 0x200), mload(add(modulus, 0xa0)))
            mstore(add(input, 0x220), mload(add(modulus, 0xc0)))
            mstore(add(input, 0x240), mload(add(modulus, 0xe0)))
            mstore(add(input, 0x260), mload(add(modulus, 0x100)))

            success := staticcall(gas(), 5, input, 0x280, add(result, 0x20), RSA_BYTES)
        }

        if (!success) {
            revert ModExpFailed();
        }
    }

    function _modExpBlob(bytes calldata proof, uint256 baseOffset, uint256 exponent, bytes memory modulus)
        private
        view
        returns (bytes memory result)
    {
        result = new bytes(RSA_BYTES);
        bool success;

        assembly ("memory-safe") {
            // Same EIP-198 layout as _modExp, but the 256-byte base is read directly from proof calldata.
            let base := add(proof.offset, baseOffset)
            let input := mload(0x40)
            mstore(input, RSA_BYTES)
            mstore(add(input, 0x20), 0x20)
            mstore(add(input, 0x40), RSA_BYTES)
            mstore(add(input, 0x60), calldataload(base))
            mstore(add(input, 0x80), calldataload(add(base, 0x20)))
            mstore(add(input, 0xa0), calldataload(add(base, 0x40)))
            mstore(add(input, 0xc0), calldataload(add(base, 0x60)))
            mstore(add(input, 0xe0), calldataload(add(base, 0x80)))
            mstore(add(input, 0x100), calldataload(add(base, 0xa0)))
            mstore(add(input, 0x120), calldataload(add(base, 0xc0)))
            mstore(add(input, 0x140), calldataload(add(base, 0xe0)))
            mstore(add(input, 0x160), exponent)
            mstore(add(input, 0x180), mload(add(modulus, 0x20)))
            mstore(add(input, 0x1a0), mload(add(modulus, 0x40)))
            mstore(add(input, 0x1c0), mload(add(modulus, 0x60)))
            mstore(add(input, 0x1e0), mload(add(modulus, 0x80)))
            mstore(add(input, 0x200), mload(add(modulus, 0xa0)))
            mstore(add(input, 0x220), mload(add(modulus, 0xc0)))
            mstore(add(input, 0x240), mload(add(modulus, 0xe0)))
            mstore(add(input, 0x260), mload(add(modulus, 0x100)))

            success := staticcall(gas(), 5, input, 0x280, add(result, 0x20), RSA_BYTES)
        }

        if (!success) {
            revert ModExpFailed();
        }
    }

    function _mulMod(bytes memory left, bytes memory right, bytes memory modulus) private view returns (bytes memory) {
        bytes memory sum = _addMod(left, right, modulus);
        bytes memory sumSquared = _modExp(sum, 2, modulus);
        bytes memory leftSquared = _modExp(left, 2, modulus);
        bytes memory rightSquared = _modExp(right, 2, modulus);
        bytes memory doubledProduct = _subMod(_subMod(sumSquared, leftSquared, modulus), rightSquared, modulus);

        return _halfMod(doubledProduct, modulus);
    }

    function _mulModBlobMemory(bytes calldata proof, uint256 leftOffset, bytes memory right, bytes memory modulus)
        private
        view
        returns (bytes memory)
    {
        bytes memory sum = _addModBlobMemory(proof, leftOffset, right, modulus);
        bytes memory sumSquared = _modExp(sum, 2, modulus);
        bytes memory leftSquared = _modExpBlob(proof, leftOffset, 2, modulus);
        bytes memory rightSquared = _modExp(right, 2, modulus);
        bytes memory doubledProduct = _subMod(_subMod(sumSquared, leftSquared, modulus), rightSquared, modulus);

        return _halfMod(doubledProduct, modulus);
    }

    function _addMod(bytes memory left, bytes memory right, bytes memory modulus)
        private
        pure
        returns (bytes memory result)
    {
        result = new bytes(RSA_BYTES);
        uint256 carry;

        assembly ("memory-safe") {
            // Add two 256-byte big-endian integers word-by-word from least significant word to most.
            let resultData := add(result, 0x20)
            let leftData := add(left, 0x20)
            let rightData := add(right, 0x20)

            for { let offset := 0xe0 } 1 { offset := sub(offset, 0x20) } {
                let leftWord := mload(add(leftData, offset))
                let partial := add(leftWord, mload(add(rightData, offset)))
                let overflow := lt(partial, leftWord)
                let sum := add(partial, carry)
                overflow := or(overflow, lt(sum, partial))
                mstore(add(resultData, offset), sum)
                carry := overflow

                if iszero(offset) { break }
            }
        }

        if (carry != 0) {
            return _subExtended(result, modulus, carry);
        }

        if (_compare(result, modulus) >= 0) {
            return _sub(result, modulus);
        }
    }

    function _addModBlobMemory(bytes calldata proof, uint256 leftOffset, bytes memory right, bytes memory modulus)
        private
        pure
        returns (bytes memory result)
    {
        result = new bytes(RSA_BYTES);
        uint256 carry;

        assembly ("memory-safe") {
            // Add a 256-byte big-endian calldata integer to a memory integer, least significant word first.
            let resultData := add(result, 0x20)
            let leftData := add(proof.offset, leftOffset)
            let rightData := add(right, 0x20)

            for { let offset := 0xe0 } 1 { offset := sub(offset, 0x20) } {
                let leftWord := calldataload(add(leftData, offset))
                let partial := add(leftWord, mload(add(rightData, offset)))
                let overflow := lt(partial, leftWord)
                let sum := add(partial, carry)
                overflow := or(overflow, lt(sum, partial))
                mstore(add(resultData, offset), sum)
                carry := overflow

                if iszero(offset) { break }
            }
        }

        if (carry != 0) {
            return _subExtended(result, modulus, carry);
        }

        if (_compare(result, modulus) >= 0) {
            return _sub(result, modulus);
        }
    }

    function _subMod(bytes memory left, bytes memory right, bytes memory modulus) private pure returns (bytes memory) {
        if (_compare(left, right) >= 0) {
            return _sub(left, right);
        }

        bytes memory difference = _sub(right, left);
        return _sub(modulus, difference);
    }

    function _halfMod(bytes memory value, bytes memory modulus) private pure returns (bytes memory result) {
        uint256 carry;
        bytes memory input = value;

        if ((uint8(value[RSA_BYTES - 1]) & 1) == 1) {
            input = new bytes(RSA_BYTES);

            assembly ("memory-safe") {
                // Make an odd value even by adding the odd modulus before the right shift.
                let inputData := add(input, 0x20)
                let valueData := add(value, 0x20)
                let modulusData := add(modulus, 0x20)

                for { let offset := 0xe0 } 1 { offset := sub(offset, 0x20) } {
                    let valueWord := mload(add(valueData, offset))
                    let partial := add(valueWord, mload(add(modulusData, offset)))
                    let overflow := lt(partial, valueWord)
                    let sum := add(partial, carry)
                    overflow := or(overflow, lt(sum, partial))
                    mstore(add(inputData, offset), sum)
                    carry := overflow

                    if iszero(offset) { break }
                }
            }
        }

        result = new bytes(RSA_BYTES);
        uint256 nextCarry = carry;

        assembly ("memory-safe") {
            // Divide the 256-byte big-endian integer by two, propagating each word's low bit to the next word.
            let inputData := add(input, 0x20)
            let resultData := add(result, 0x20)

            for { let offset := 0 } lt(offset, RSA_BYTES) { offset := add(offset, 0x20) } {
                let word := mload(add(inputData, offset))
                mstore(add(resultData, offset), or(shl(255, nextCarry), shr(1, word)))
                nextCarry := and(word, 1)
            }
        }
    }

    function _sub(bytes memory left, bytes memory right) private pure returns (bytes memory result) {
        result = new bytes(RSA_BYTES);
        uint256 borrow;

        assembly ("memory-safe") {
            // Subtract two 256-byte big-endian integers, borrowing from least significant word to most.
            let resultData := add(result, 0x20)
            let leftData := add(left, 0x20)
            let rightData := add(right, 0x20)

            for { let offset := 0xe0 } 1 { offset := sub(offset, 0x20) } {
                let leftWord := mload(add(leftData, offset))
                let rightWord := mload(add(rightData, offset))
                let underflow := or(lt(leftWord, rightWord), and(eq(leftWord, rightWord), borrow))
                mstore(add(resultData, offset), sub(sub(leftWord, rightWord), borrow))
                borrow := underflow

                if iszero(offset) { break }
            }
        }
    }

    function _subExtended(bytes memory left, bytes memory right, uint256 carry)
        private
        pure
        returns (bytes memory result)
    {
        result = new bytes(RSA_BYTES);
        uint256 borrow;

        assembly ("memory-safe") {
            // Subtract right from a 257-bit left value; the extra high bit is tracked by carry outside memory.
            let resultData := add(result, 0x20)
            let leftData := add(left, 0x20)
            let rightData := add(right, 0x20)

            for { let offset := 0xe0 } 1 { offset := sub(offset, 0x20) } {
                let leftWord := mload(add(leftData, offset))
                let rightWord := mload(add(rightData, offset))
                let underflow := or(lt(leftWord, rightWord), and(eq(leftWord, rightWord), borrow))
                mstore(add(resultData, offset), sub(sub(leftWord, rightWord), borrow))
                borrow := underflow

                if iszero(offset) { break }
            }
        }

        uint256 highWord;
        unchecked {
            highWord = carry - borrow;
        }
        assert(highWord == 0);
    }

    function _compare(bytes memory left, bytes memory right) private pure returns (int256 result) {
        assembly ("memory-safe") {
            // Compare two 256-byte big-endian integers from most significant word to least.
            let leftData := add(left, 0x20)
            let rightData := add(right, 0x20)

            for { let offset := 0 } lt(offset, RSA_BYTES) { offset := add(offset, 0x20) } {
                let leftWord := mload(add(leftData, offset))
                let rightWord := mload(add(rightData, offset))

                if lt(leftWord, rightWord) {
                    result := sub(0, 1)
                    break
                }
                if gt(leftWord, rightWord) {
                    result := 1
                    break
                }
            }
        }
    }

    function _isZero(bytes memory value) private pure returns (bool result) {
        result = true;

        assembly ("memory-safe") {
            // Scan the 256-byte value by word; any non-zero word makes the integer non-zero.
            let valueData := add(value, 0x20)

            for { let offset := 0 } lt(offset, RSA_BYTES) { offset := add(offset, 0x20) } {
                if mload(add(valueData, offset)) {
                    result := 0
                    break
                }
            }
        }
    }

    function _isZeroBlob(bytes calldata proof, uint256 valueOffset) private pure returns (bool result) {
        for (uint256 index = 0; index < 8; ++index) {
            bytes32 word;
            assembly ("memory-safe") {
                // Each proof element is eight contiguous 32-byte calldata words.
                word := calldataload(add(add(proof.offset, valueOffset), mul(index, 0x20)))
            }
            if (word != bytes32(0)) {
                return false;
            }
        }

        return true;
    }

    function _compareBlobMemory(bytes calldata proof, uint256 leftOffset, bytes memory right)
        private
        pure
        returns (int256 result)
    {
        assembly ("memory-safe") {
            // Compare a 256-byte calldata integer with a 256-byte memory integer, most significant word first.
            let left := add(proof.offset, leftOffset)
            for { let offset := 0 } lt(offset, RSA_BYTES) { offset := add(offset, 0x20) } {
                let leftWord := calldataload(add(left, offset))
                let rightWord := mload(add(add(right, 0x20), offset))

                if lt(leftWord, rightWord) {
                    result := sub(0, 1)
                    break
                }
                if gt(leftWord, rightWord) {
                    result := 1
                    break
                }
            }
        }
    }

    function _equal(bytes memory left, bytes memory right) private pure returns (bool result) {
        result = true;

        assembly ("memory-safe") {
            // Equality for fixed 256-byte integers: xor each aligned word and stop on the first difference.
            let leftData := add(left, 0x20)
            let rightData := add(right, 0x20)

            for { let offset := 0 } lt(offset, RSA_BYTES) { offset := add(offset, 0x20) } {
                if xor(mload(add(leftData, offset)), mload(add(rightData, offset))) {
                    result := 0
                    break
                }
            }
        }
    }
}
