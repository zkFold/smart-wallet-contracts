// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

library EmailEscrowTypes {
    // A cell is the EVM escrow unit: one recipient email hash, one asset, and one sender-funded relay budget.
    struct Cell {
        bytes32 emailHash;
        address sender;
        address token;
        uint256 amount;
        uint256 relayFee;
        uint256 nonce;
        uint256 createdAt;
    }

    struct GoogleKey {
        bool enabled;
        bytes modulus;
        uint32 exponent;
    }

    struct StoredGoogleKey {
        bool enabled;
        bytes modulus;
    }

    // The signer controls Google key and audience replacement; Google itself only signs JWTs used during claim.
    struct GoogleKeyInput {
        bytes kid;
        bytes modulus;
        uint32 exponent;
    }

    struct KeyRegistryUpdate {
        GoogleKeyInput[] keys;
        uint256 nonce;
        uint256 deadline;
    }

    struct SignerSignature {
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    struct JwtPublicData {
        bytes headerB64;
        bytes payloadB64;
        uint32 emailOffset;
        uint32 emailLength;
        uint32 audOffset;
        uint32 audLength;
        uint32 expOffset;
        uint32 expLength;
        uint32 emailVerifiedOffset;
    }

    struct CellClaim {
        bytes32 cellId;
        bytes proof;
    }

    struct ClaimContext {
        bytes32 kidHash;
        bytes modulus;
        bytes message;
        bytes32 emailHash;
        address recipient;
        address relayer;
    }
}
