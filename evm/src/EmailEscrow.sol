// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {InvalidSigner} from "./errors/EmailEscrowErrors.sol";
import {EmailEscrowClaim} from "./flows/EmailEscrowClaim.sol";

// Public escrow surface. The inherited contracts separate state, registry updates, cell lifecycle, and claim flow.
contract EmailEscrow is EmailEscrowClaim {
    constructor(address googleKeyUpdateSigner_, bytes[] memory googleAudiences_) {
        if (googleKeyUpdateSigner_ == address(0)) {
            revert InvalidSigner(address(0));
        }

        _googleKeyUpdateSigner = googleKeyUpdateSigner_;
        _initializeGoogleAudiences(googleAudiences_);
    }
}
