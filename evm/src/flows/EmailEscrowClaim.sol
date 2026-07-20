// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {
    CellDoesNotExist,
    InvalidClaimCount,
    InvalidJwtEmailHash,
    InvalidJwtPayload,
    InvalidRecipient,
    JwtExpired
} from "../errors/EmailEscrowErrors.sol";
import {Base64Url} from "../libraries/Base64Url.sol";
import {JwtPublicFields} from "../libraries/JwtPublicFields.sol";
import {RsaPkcs1Sha256} from "../libraries/RsaPkcs1Sha256.sol";
import {SafeTransfer} from "../libraries/SafeTransfer.sol";
import {SigmaTranscript} from "../libraries/SigmaTranscript.sol";
import {SigmaVerifier} from "../libraries/SigmaVerifier.sol";
import {EmailEscrowTypes as Types} from "../types/EmailEscrowTypes.sol";
import {EmailEscrowCells} from "./EmailEscrowCells.sol";

abstract contract EmailEscrowClaim is EmailEscrowCells {
    function claim(
        bytes calldata kid,
        Types.JwtPublicData calldata jwt,
        Types.CellClaim[] calldata claims,
        address recipient
    ) external {
        // Claim flow:
        // 1. Validate the recipient and bounded batch size.
        // 2. Resolve an active Google RSA key by kid.
        // 3. Decode the public JWT payload and verify the allowed public claims.
        // 4. Build the RS256 message representative used by the sigma proof.
        // 5. For each cell, verify email ownership and a proof bound to this contract, cell, recipient, and relayer.
        _claim(kid, jwt, claims, recipient);
    }

    function _claim(
        bytes calldata kid,
        Types.JwtPublicData calldata jwt,
        Types.CellClaim[] calldata claims,
        address recipient
    ) internal {
        if (recipient == address(0)) {
            revert InvalidRecipient();
        }

        uint256 claimCount = claims.length;
        if (claimCount == 0 || claimCount > MAX_CLAIMS) {
            revert InvalidClaimCount(claimCount);
        }

        (bytes32 kidHash, bytes memory modulus) = _requireGoogleKey(kid);
        bytes memory payload = Base64Url.decode(jwt.payloadB64);
        bytes32 emailHash = _validateJwtAndHashEmail(payload, jwt);
        // The sigma proof is over the padded RS256 message representative, not over raw JWT bytes.
        bytes memory message =
            RsaPkcs1Sha256.messageRepresentative(jwt.headerB64, jwt.payloadB64, SigmaTranscript.RSA_BYTES);

        Types.ClaimContext memory context = Types.ClaimContext({
            kidHash: kidHash,
            modulus: modulus,
            message: message,
            emailHash: emailHash,
            recipient: recipient,
            relayer: msg.sender
        });

        for (uint256 index = 0; index < claimCount; ++index) {
            _claimCell(context, claims[index]);
        }
    }

    function _claimCell(Types.ClaimContext memory context, Types.CellClaim calldata claim_) internal {
        bytes32 cellId = claim_.cellId;
        Types.Cell memory cell = _cells[cellId];

        if (cell.amount == 0) {
            revert CellDoesNotExist(cellId);
        }
        if (cell.emailHash != context.emailHash) {
            revert InvalidJwtEmailHash(cell.emailHash, context.emailHash);
        }

        // The proof binds the JWT signature to this exact cell, recipient, relayer, key, chain, and contract.
        bytes32 contextHash = SigmaTranscript.contextHash(
            block.chainid,
            address(this),
            cellId,
            context.recipient,
            context.relayer,
            context.kidHash,
            context.modulus,
            context.message
        );
        SigmaVerifier.verifyBlob(context.modulus, context.message, contextHash, claim_.proof);

        // State transition: consume exactly one live cell, then pay the recipient and relayer.
        delete _cells[cellId];

        _transferAsset(cell.token, context.recipient, cell.amount);
        SafeTransfer.transferNative(context.relayer, cell.relayFee);

        emit CellClaimed(
            cellId, cell.emailHash, context.recipient, cell.token, cell.amount, context.relayer, cell.relayFee
        );
    }

    function _validateJwtAndHashEmail(bytes memory payload, Types.JwtPublicData calldata jwt)
        internal
        view
        returns (bytes32 emailHash)
    {
        JwtPublicFields.ValidationResult memory result = JwtPublicFields.validate(
            payload,
            JwtPublicFields.FieldOffsets({
                emailOffset: jwt.emailOffset,
                emailLength: jwt.emailLength,
                audOffset: jwt.audOffset,
                audLength: jwt.audLength,
                expOffset: jwt.expOffset,
                expLength: jwt.expLength,
                emailVerifiedOffset: jwt.emailVerifiedOffset
            })
        );

        if (result.expiration <= block.timestamp) {
            revert JwtExpired(result.expiration, block.timestamp);
        }
        if (!_isGoogleAudienceHash(result.audienceHash)) {
            revert InvalidJwtPayload();
        }

        emailHash = result.emailHash;
    }
}
