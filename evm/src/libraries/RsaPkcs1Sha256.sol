// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {InvalidJwtPayload} from "../errors/EmailEscrowErrors.sol";

library RsaPkcs1Sha256 {
    function messageRepresentative(bytes calldata headerB64, bytes calldata payloadB64, uint256 rsaBytes)
        internal
        view
        returns (bytes memory message)
    {
        bytes32 digest;
        bool success;
        uint256 inputLength = headerB64.length + 1 + payloadB64.length;

        assembly ("memory-safe") {
            // Build the JWT signing input as headerB64 || "." || payloadB64, then call SHA-256 precompile 0x02.
            let input := mload(0x40)
            calldatacopy(input, headerB64.offset, headerB64.length)
            mstore8(add(input, headerB64.length), 0x2e)
            calldatacopy(add(add(input, headerB64.length), 1), payloadB64.offset, payloadB64.length)
            success := staticcall(gas(), 2, input, inputLength, 0x00, 0x20)
            digest := mload(0x00)
        }

        if (!success) {
            revert InvalidJwtPayload();
        }

        message = new bytes(rsaBytes);

        assembly ("memory-safe") {
            // Write the 256-byte PKCS#1 v1.5 SHA-256 representative: 0x0001 || FF* || 00 || DigestInfo || digest.
            let data := add(message, 0x20)
            mstore(data, 0x0001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            mstore(add(data, 0x20), not(0))
            mstore(add(data, 0x40), not(0))
            mstore(add(data, 0x60), not(0))
            mstore(add(data, 0x80), not(0))
            mstore(add(data, 0xa0), not(0))
            mstore(add(data, 0xc0), 0xffffffffffffffffffffffff003031300d060960864801650304020105000420)
            mstore(add(message, 0x100), digest)
        }
    }
}
