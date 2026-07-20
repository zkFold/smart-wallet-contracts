// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

library SigmaTranscript {
    error InvalidRsaBytesLength(uint256 actual);

    uint256 internal constant RSA_BYTES = 256;
    uint256 internal constant RSA_EXPONENT = 65_537;
    bytes32 internal constant SIGMA_DOMAIN_HASH = keccak256(bytes("zkFold.smart-wallet-v2.sigma.v1"));

    function contextHash(
        uint256 chainId,
        address verifyingContract,
        bytes32 cellId,
        address recipient,
        address relayer,
        bytes32 kidHash,
        bytes memory modulus,
        bytes memory message
    ) internal pure returns (bytes32 result) {
        if (modulus.length != RSA_BYTES) {
            revert InvalidRsaBytesLength(modulus.length);
        }
        if (message.length != RSA_BYTES) {
            revert InvalidRsaBytesLength(message.length);
        }

        bytes32 domainHash = SIGMA_DOMAIN_HASH;
        bytes32 modulusHash = _efficientKeccak(modulus);
        bytes32 messageHash = _efficientKeccak(message);

        assembly ("memory-safe") {
            // Transcript context layout binds chain, contract, cell, actors, Google key, modulus, and JWT message.
            let ptr := mload(0x40)
            mstore(ptr, domainHash)
            mstore(add(ptr, 0x20), chainId)
            mstore(add(ptr, 0x40), and(verifyingContract, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x60), cellId)
            mstore(add(ptr, 0x80), and(recipient, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0xa0), and(relayer, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0xc0), kidHash)
            mstore(add(ptr, 0xe0), modulusHash)
            mstore(add(ptr, 0x100), messageHash)
            result := keccak256(ptr, 0x120)
        }
    }

    function commitmentsHash(bytes[8] memory commitments) internal pure returns (bytes32 result) {
        bytes32[8] memory commitmentHashes;

        for (uint256 index = 0; index < 8; ++index) {
            if (commitments[index].length != RSA_BYTES) {
                revert InvalidRsaBytesLength(commitments[index].length);
            }

            commitmentHashes[index] = _efficientKeccak(commitments[index]);
        }

        assembly ("memory-safe") {
            // Hash the eight 32-byte commitment hashes as one contiguous memory block.
            result := keccak256(commitmentHashes, 0x100)
        }
    }

    function commitmentsHashBlob(bytes calldata proof) internal pure returns (bytes32 result) {
        bytes32[8] memory commitmentHashes;

        for (uint256 index = 0; index < 8; ++index) {
            commitmentHashes[index] = _efficientKeccakCalldataSpan(proof, index * RSA_BYTES, RSA_BYTES);
        }

        assembly ("memory-safe") {
            // Hash the eight calldata-derived commitment hashes as one contiguous memory block.
            result := keccak256(commitmentHashes, 0x100)
        }
    }

    function challenge(bytes32 contextHash_, bytes32 commitmentsHash_, uint8 round)
        internal
        pure
        returns (uint256 result)
    {
        bytes32 digest;

        assembly ("memory-safe") {
            // Fiat-Shamir input layout: contextHash || commitmentsHash || round.
            let ptr := mload(0x40)
            mstore(ptr, contextHash_)
            mstore(add(ptr, 0x20), commitmentsHash_)
            mstore(add(ptr, 0x40), round)
            digest := keccak256(ptr, 0x60)
        }

        result = uint256(digest) % RSA_EXPONENT;
    }

    function _efficientKeccak(bytes memory data) private pure returns (bytes32 result) {
        assembly ("memory-safe") {
            // Solidity bytes memory layout is length word followed by the byte payload.
            result := keccak256(add(data, 0x20), mload(data))
        }
    }

    function _efficientKeccakCalldataSpan(bytes calldata data, uint256 offset, uint256 length)
        private
        pure
        returns (bytes32 result)
    {
        assembly ("memory-safe") {
            // Copy the requested proof span from calldata to scratch memory before hashing it.
            let ptr := mload(0x40)
            calldatacopy(ptr, add(data.offset, offset), length)
            result := keccak256(ptr, length)
        }
    }
}
