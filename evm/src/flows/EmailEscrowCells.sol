// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {
    CellDoesNotExist,
    InvalidNativeAmount,
    InvalidRelayFeeTopUp,
    InvalidToken,
    InvalidTokenAmount,
    InvalidTokenBalanceDelta,
    RefundNotAvailable,
    RelayFeeTopUpClosed
} from "../errors/EmailEscrowErrors.sol";
import {EscrowAssetTransfers} from "../libraries/EscrowAssetTransfers.sol";
import {SafeTransfer} from "../libraries/SafeTransfer.sol";
import {EmailEscrowRegistry} from "./EmailEscrowRegistry.sol";
import {EmailEscrowTypes as Types} from "../types/EmailEscrowTypes.sol";

abstract contract EmailEscrowCells is EmailEscrowRegistry {
    function sendNative(bytes32 emailHash, uint256 relayFeeBudget) external payable returns (bytes32 cellId) {
        // Native send flow:
        // msg.value funds both the claimable escrow amount and the native relay-fee budget.
        if (msg.value <= relayFeeBudget) {
            revert InvalidNativeAmount();
        }

        uint256 amount = msg.value - relayFeeBudget;
        cellId = _createCell(emailHash, NATIVE_TOKEN, amount, relayFeeBudget);
    }

    function sendERC20(bytes32 emailHash, address token, uint256 amount) external payable returns (bytes32 cellId) {
        // ERC-20 send flow:
        // pull exactly one token amount from the sender and keep msg.value only as the relay-fee budget.
        if (token == NATIVE_TOKEN) {
            revert InvalidToken();
        }
        if (amount == 0) {
            revert InvalidTokenAmount();
        }

        uint256 received = EscrowAssetTransfers.pullExactERC20(token, msg.sender, address(this), amount);
        if (received != amount) {
            revert InvalidTokenBalanceDelta(amount, received);
        }

        cellId = _createCell(emailHash, token, amount, msg.value);
    }

    function topUpRelayFee(bytes32 cellId) external payable returns (uint256 relayFee) {
        // Relay top-up flow:
        // anyone can add native budget to a live cell before the refund window opens.
        if (msg.value == 0) {
            revert InvalidRelayFeeTopUp();
        }

        Types.Cell storage cell = _cells[cellId];
        if (cell.amount == 0) {
            revert CellDoesNotExist(cellId);
        }
        uint256 availableAt = cell.createdAt + REFUND_TIMEOUT_SECONDS;
        if (block.timestamp >= availableAt) {
            revert RelayFeeTopUpClosed(availableAt, block.timestamp);
        }

        relayFee = cell.relayFee + msg.value;
        cell.relayFee = relayFee;

        emit RelayFeeToppedUp(cellId, cell.emailHash, msg.sender, msg.value, relayFee);
    }

    function refund(bytes32 cellId) external returns (bytes32 refundedCellId) {
        // Refund flow:
        // after the timeout, the sender recovers the escrowed asset and any unspent relay budget.
        Types.Cell memory cell = _cells[cellId];

        if (cell.amount == 0) {
            revert CellDoesNotExist(cellId);
        }

        uint256 availableAt = cell.createdAt + REFUND_TIMEOUT_SECONDS;
        if (block.timestamp < availableAt) {
            revert RefundNotAvailable(availableAt, block.timestamp);
        }

        delete _cells[cellId];

        _transferAsset(cell.token, cell.sender, cell.amount);
        SafeTransfer.transferNative(cell.sender, cell.relayFee);

        emit CellRefunded(cellId, cell.emailHash, cell.sender, cell.token, cell.amount, cell.relayFee);

        return cellId;
    }

    function _createCell(bytes32 emailHash, address token, uint256 amount, uint256 relayFee)
        internal
        returns (bytes32 cellId)
    {
        uint256 nonce = perEmailCounter[emailHash];
        cellId = computeCellId(emailHash, nonce);

        perEmailCounter[emailHash] = nonce + 1;
        _cells[cellId] = Types.Cell({
            emailHash: emailHash,
            sender: msg.sender,
            token: token,
            amount: amount,
            relayFee: relayFee,
            nonce: nonce,
            createdAt: block.timestamp
        });

        emit CellCreated(cellId, emailHash, msg.sender, nonce, token, amount, relayFee);
    }

    function _transferAsset(address token, address recipient, uint256 amount) internal {
        uint256 actual = EscrowAssetTransfers.pushAsset(NATIVE_TOKEN, token, recipient, amount);
        if (actual != amount) {
            revert InvalidTokenBalanceDelta(amount, actual);
        }
    }
}
