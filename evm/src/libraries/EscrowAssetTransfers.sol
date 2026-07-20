// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {SafeTransfer} from "./SafeTransfer.sol";

library EscrowAssetTransfers {
    function pullExactERC20(address token, address from, address to, uint256 amount)
        internal
        returns (uint256 received)
    {
        uint256 beforeBalance = SafeTransfer.balanceOf(token, to);
        SafeTransfer.transferFrom(token, from, to, amount);
        uint256 afterBalance = SafeTransfer.balanceOf(token, to);

        if (afterBalance < beforeBalance) {
            return 0;
        }

        received = afterBalance - beforeBalance;
    }

    function pushAsset(address nativeToken, address token, address recipient, uint256 amount)
        internal
        returns (uint256 actual)
    {
        if (token == nativeToken) {
            SafeTransfer.transferNative(recipient, amount);
            return amount;
        }

        uint256 beforeBalance = SafeTransfer.balanceOf(token, address(this));
        SafeTransfer.transfer(token, recipient, amount);
        uint256 afterBalance = SafeTransfer.balanceOf(token, address(this));

        if (beforeBalance > afterBalance) {
            actual = beforeBalance - afterBalance;
        }
    }
}
