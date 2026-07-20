// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

library EfficientHash {
    function memoryBytes(bytes memory data) internal pure returns (bytes32 result) {
        assembly ("memory-safe") {
            // Solidity bytes memory layout is length word followed by the byte payload.
            result := keccak256(add(data, 0x20), mload(data))
        }
    }

    function memorySpan(bytes memory data, uint256 offset, uint256 length) internal pure returns (bytes32 result) {
        assembly ("memory-safe") {
            // Hash a caller-validated span inside the bytes payload without copying.
            result := keccak256(add(add(data, 0x20), offset), length)
        }
    }

    function calldataBytes(bytes calldata data) internal pure returns (bytes32 result) {
        assembly ("memory-safe") {
            // Copy dynamic calldata bytes to scratch memory because keccak256 operates on memory.
            let ptr := mload(0x40)
            calldatacopy(ptr, data.offset, data.length)
            result := keccak256(ptr, data.length)
        }
    }

    function calldataBytes32Array(bytes32[] calldata data) internal pure returns (bytes32 result) {
        assembly ("memory-safe") {
            // A calldata bytes32[] payload is already a contiguous word array at data.offset.
            result := keccak256(data.offset, mul(data.length, 0x20))
        }
    }
}
