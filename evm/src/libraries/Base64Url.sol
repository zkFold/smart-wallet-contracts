// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {InvalidJwtPayload} from "../errors/EmailEscrowErrors.sol";

library Base64Url {
    function decode(bytes calldata input) internal pure returns (bytes memory output) {
        uint256 inputLength = input.length;
        uint256 remainder = inputLength % 4;

        if (remainder == 1) {
            revert InvalidJwtPayload();
        }

        uint256 outputLength = inputLength * 3 / 4;

        output = new bytes(outputLength);
        uint256 outputIndex;

        for (uint256 inputIndex = 0; inputIndex < inputLength; inputIndex += 4) {
            uint256 value0 = _value(input[inputIndex]);
            uint256 value1 = _value(input[inputIndex + 1]);
            uint256 value2;
            uint256 value3;

            if (inputIndex + 2 < inputLength) {
                value2 = _value(input[inputIndex + 2]);
            }
            if (inputIndex + 3 < inputLength) {
                value3 = _value(input[inputIndex + 3]);
            }

            uint256 decoded = (value0 << 18) | (value1 << 12) | (value2 << 6) | value3;

            output[outputIndex] = _byte(decoded >> 16);
            ++outputIndex;

            if (outputIndex < outputLength) {
                output[outputIndex] = _byte(decoded >> 8);
                ++outputIndex;
            }
            if (outputIndex < outputLength) {
                output[outputIndex] = _byte(decoded);
                ++outputIndex;
            }
        }
    }

    function _value(bytes1 encoded) private pure returns (uint256) {
        uint8 value = uint8(encoded);

        if (value >= 0x41 && value <= 0x5a) {
            return value - 0x41;
        }
        if (value >= 0x61 && value <= 0x7a) {
            return value - 0x47;
        }
        if (value >= 0x30 && value <= 0x39) {
            return value + 0x04;
        }
        if (value == 0x2d) {
            return 62;
        }
        if (value == 0x5f) {
            return 63;
        }

        revert InvalidJwtPayload();
    }

    function _byte(uint256 value) private pure returns (bytes1 result) {
        assembly ("memory-safe") {
            // bytes1 occupies the high byte of its 32-byte ABI word.
            result := shl(248, and(value, 0xff))
        }
    }
}
