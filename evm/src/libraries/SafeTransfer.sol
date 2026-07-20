// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {TokenBalanceReadFailed, TransferFailed, TransferFromFailed} from "../errors/EmailEscrowErrors.sol";
import {IERC20} from "../interfaces/IERC20.sol";

library SafeTransfer {
    function balanceOf(address token, address account) internal view returns (uint256 balance) {
        (bool success, bytes memory returnData) = token.staticcall(abi.encodeCall(IERC20.balanceOf, (account)));

        if (!success || returnData.length < 32) {
            revert TokenBalanceReadFailed();
        }

        balance = abi.decode(returnData, (uint256));
    }

    function transfer(address token, address to, uint256 amount) internal {
        (bool success, bytes memory returnData) = token.call(abi.encodeCall(IERC20.transfer, (to, amount)));

        if (!success) {
            revert TransferFailed();
        }

        if (returnData.length == 0) {
            return;
        }

        if (returnData.length != 32 || !abi.decode(returnData, (bool))) {
            revert TransferFailed();
        }
    }

    function transferFrom(address token, address from, address to, uint256 amount) internal {
        (bool success, bytes memory returnData) = token.call(abi.encodeCall(IERC20.transferFrom, (from, to, amount)));

        if (!success) {
            revert TransferFromFailed();
        }

        if (returnData.length == 0) {
            return;
        }

        if (returnData.length != 32 || !abi.decode(returnData, (bool))) {
            revert TransferFromFailed();
        }
    }

    function transferNative(address to, uint256 amount) internal {
        if (amount == 0) {
            return;
        }

        (bool success,) = to.call{value: amount}("");

        if (!success) {
            revert TransferFailed();
        }
    }
}
