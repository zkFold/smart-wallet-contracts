// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {InvalidJwtPayload} from "../errors/EmailEscrowErrors.sol";
import {EfficientHash} from "./EfficientHash.sol";

library JwtPublicFields {
    struct FieldOffsets {
        uint256 emailOffset;
        uint256 emailLength;
        uint256 audOffset;
        uint256 audLength;
        uint256 expOffset;
        uint256 expLength;
        uint256 emailVerifiedOffset;
    }

    struct ValidationResult {
        bytes32 emailHash;
        bytes32 audienceHash;
        uint256 expiration;
    }

    function validate(bytes memory payload, FieldOffsets memory fields)
        internal
        pure
        returns (ValidationResult memory result)
    {
        _requireQuotedSpan(payload, fields.emailOffset, fields.emailLength, '"email":"');
        _requireLiteralSpan(payload, fields.emailVerifiedOffset, 4, '"email_verified":', "true");
        _requireQuotedSpan(payload, fields.audOffset, fields.audLength, '"aud":"');

        result.expiration = _requireExp(payload, fields.expOffset, fields.expLength);
        result.audienceHash = EfficientHash.memorySpan(payload, fields.audOffset, fields.audLength);
        result.emailHash = _emailHash(payload, fields.emailOffset, fields.emailLength);
    }

    function _requireQuotedSpan(bytes memory payload, uint256 offset, uint256 length, bytes memory prefix)
        private
        pure
    {
        if (
            length == 0 || offset < prefix.length || offset + length >= payload.length
                || !_spanEquals(payload, offset - prefix.length, prefix) || payload[offset + length] != '"'
        ) {
            revert InvalidJwtPayload();
        }
    }

    function _requireLiteralSpan(
        bytes memory payload,
        uint256 offset,
        uint256 length,
        bytes memory prefix,
        bytes memory expected
    ) private pure {
        if (
            length != expected.length || offset < prefix.length || offset + length > payload.length
                || !_spanEquals(payload, offset - prefix.length, prefix) || !_spanEquals(payload, offset, expected)
        ) {
            revert InvalidJwtPayload();
        }
    }

    function _requireExp(bytes memory payload, uint256 offset, uint256 length)
        private
        pure
        returns (uint256 expiration)
    {
        _requireLiteralPrefix(payload, offset, length, '"exp":');

        for (uint256 index = 0; index < length; ++index) {
            uint8 character = uint8(payload[offset + index]);
            if (character < 0x30 || character > 0x39) {
                revert InvalidJwtPayload();
            }
            if (expiration > (type(uint64).max - (character - 0x30)) / 10) {
                revert InvalidJwtPayload();
            }

            expiration = expiration * 10 + (character - 0x30);
        }
    }

    function _requireLiteralPrefix(bytes memory payload, uint256 offset, uint256 length, bytes memory prefix)
        private
        pure
    {
        if (
            length == 0 || offset < prefix.length || offset + length > payload.length
                || !_spanEquals(payload, offset - prefix.length, prefix)
        ) {
            revert InvalidJwtPayload();
        }
    }

    function _emailHash(bytes memory payload, uint256 offset, uint256 length) private pure returns (bytes32) {
        for (uint256 index = 0; index < length; ++index) {
            uint8 character = uint8(payload[offset + index]);
            if (character > 0x7f || character == 0x22 || character == 0x5c) {
                revert InvalidJwtPayload();
            }
        }

        return EfficientHash.memorySpan(payload, offset, length);
    }

    function _spanEquals(bytes memory data, uint256 offset, bytes memory expected) private pure returns (bool) {
        if (offset + expected.length > data.length) {
            return false;
        }

        for (uint256 index = 0; index < expected.length; ++index) {
            if (data[offset + index] != expected[index]) {
                return false;
            }
        }

        return true;
    }
}
