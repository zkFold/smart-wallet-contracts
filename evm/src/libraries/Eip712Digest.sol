// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {EfficientHash} from "./EfficientHash.sol";

library Eip712Digest {
    function domainSeparator(bytes32 typeHash, bytes32 nameHash, bytes32 versionHash)
        internal
        view
        returns (bytes32 separator)
    {
        assembly ("memory-safe") {
            // EIP-712 domain layout: typeHash || nameHash || versionHash || chainId || verifyingContract.
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), nameHash)
            mstore(add(ptr, 0x40), versionHash)
            mstore(add(ptr, 0x60), chainid())
            mstore(add(ptr, 0x80), and(address(), 0xffffffffffffffffffffffffffffffffffffffff))
            separator := keccak256(ptr, 0xa0)
        }
    }

    function hashTypedData(bytes32 separator, bytes32 structHash) internal pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            // EIP-191 typed-data digest layout: "\x19\x01" || domainSeparator || structHash.
            let ptr := mload(0x40)
            mstore(ptr, shl(240, 0x1901))
            mstore(add(ptr, 0x02), separator)
            mstore(add(ptr, 0x22), structHash)
            digest := keccak256(ptr, 0x42)
        }
    }

    function hashAudienceUpdateStruct(bytes32 typeHash, bytes32[] calldata audienceHashes, uint256 nonce)
        internal
        pure
        returns (bytes32 structHash)
    {
        bytes32 audienceHashesHash = EfficientHash.calldataBytes32Array(audienceHashes);

        assembly ("memory-safe") {
            // EIP-712 struct hash layout: typeHash || keccak(audienceHashes) || nonce.
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), audienceHashesHash)
            mstore(add(ptr, 0x40), nonce)
            structHash := keccak256(ptr, 0x60)
        }
    }

    function hashSignerUpdateStruct(bytes32 typeHash, address newSigner) internal pure returns (bytes32 structHash) {
        assembly ("memory-safe") {
            // EIP-712 struct hash layout: typeHash || 20-byte signer address left-padded to one word.
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), and(newSigner, 0xffffffffffffffffffffffffffffffffffffffff))
            structHash := keccak256(ptr, 0x40)
        }
    }
}
