// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

library CellId {
    function compute(bytes32 domainHash, bytes32 emailHash, uint256 nonce) internal pure returns (bytes32 cellId) {
        assembly ("memory-safe") {
            // Hash exactly domainHash || emailHash || nonce to keep cell ids protocol-scoped and deterministic.
            let ptr := mload(0x40)
            mstore(ptr, domainHash)
            mstore(add(ptr, 0x20), emailHash)
            mstore(add(ptr, 0x40), nonce)
            cellId := keccak256(ptr, 0x60)
        }
    }
}
