// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {
    DuplicateGoogleKid,
    GoogleKeyDisabled,
    GoogleKeyDoesNotExist,
    InvalidGoogleAudienceUpdateNonce,
    InvalidGoogleKid,
    InvalidKeyRegistryNonce,
    InvalidSignatureS,
    InvalidSignatureV,
    InvalidSigner,
    KeyRegistryUpdateExpired,
    TooManyGoogleKeys,
    UnsupportedGoogleKey
} from "../errors/EmailEscrowErrors.sol";
import {EfficientHash} from "../libraries/EfficientHash.sol";
import {SigmaTranscript} from "../libraries/SigmaTranscript.sol";
import {EmailEscrowState} from "../state/EmailEscrowState.sol";
import {EmailEscrowTypes as Types} from "../types/EmailEscrowTypes.sol";

abstract contract EmailEscrowRegistry is EmailEscrowState {
    function updateGoogleKeyRegistry(Types.KeyRegistryUpdate calldata update, Types.SignerSignature calldata signature)
        external
    {
        // Registry flow:
        // 1. Consume the next key-registry nonce and enforce the deadline.
        // 2. Verify that the current zkFold registry signer authorized the full replacement.
        // 3. Disable active keys omitted from the replacement set, then store each new active key.
        _updateGoogleKeyRegistry(update, signature);
    }

    function updateGoogleAudienceHashes(
        bytes32[] calldata audienceHashes,
        uint256 nonce,
        Types.SignerSignature calldata signature
    ) external {
        // Audience flow:
        // 1. Consume the next audience nonce.
        // 2. Verify the current zkFold registry signer over the whole replacement set.
        // 3. Move to a fresh epoch so claims can check audience membership with one mapping read.
        uint256 expectedNonce = googleAudienceUpdateNonce;
        if (nonce != expectedNonce) {
            revert InvalidGoogleAudienceUpdateNonce(expectedNonce, nonce);
        }

        bytes32 updateHash = hashGoogleAudienceHashesUpdate(audienceHashes, nonce);
        _verifySignerSignature(updateHash, signature);
        googleAudienceUpdateNonce = expectedNonce + 1;
        _replaceGoogleAudienceHashes(audienceHashes);

        emit GoogleAudiencesUpdated(updateHash, audienceHashes.length);
    }

    function updateGoogleKeyUpdateSigner(address newSigner, Types.SignerSignature calldata signature) external {
        // Signer-rotation flow:
        // the current signer authorizes the final handoff to the next registry-control key.
        if (newSigner == address(0)) {
            revert InvalidSigner(address(0));
        }

        bytes32 updateHash = hashGoogleKeyUpdateSignerUpdate(newSigner);
        _verifySignerSignature(updateHash, signature);

        address oldSigner = _googleKeyUpdateSigner;
        _googleKeyUpdateSigner = newSigner;

        emit GoogleKeyUpdateSignerUpdated(oldSigner, newSigner);
    }

    function _updateGoogleKeyRegistry(Types.KeyRegistryUpdate calldata update, Types.SignerSignature calldata signature)
        internal
    {
        uint256 expectedNonce = keyRegistryNonce;
        if (update.nonce != expectedNonce) {
            revert InvalidKeyRegistryNonce(expectedNonce, update.nonce);
        }
        if (update.deadline < block.timestamp) {
            revert KeyRegistryUpdateExpired(update.deadline, block.timestamp);
        }

        bytes32 updateHash = hashKeyRegistryUpdate(update);
        _verifySignerSignature(updateHash, signature);
        _validateKeys(update.keys);

        keyRegistryNonce = expectedNonce + 1;

        bytes32[] memory oldActiveKeyHashes = _activeGoogleKeyHashes;
        for (uint256 index = 0; index < oldActiveKeyHashes.length; ++index) {
            bytes32 kidHash = oldActiveKeyHashes[index];

            if (!_containsKey(update.keys, kidHash)) {
                _googleKeys[kidHash].enabled = false;
                emit GoogleKeyUpdated(kidHash, bytes(""), false);
            }
        }

        delete _activeGoogleKeyHashes;

        for (uint256 index = 0; index < update.keys.length; ++index) {
            Types.GoogleKeyInput calldata input = update.keys[index];
            bytes32 kidHash = EfficientHash.calldataBytes(input.kid);
            _googleKeys[kidHash] = Types.StoredGoogleKey({enabled: true, modulus: input.modulus});
            _activeGoogleKeyHashes.push(kidHash);

            emit GoogleKeyUpdated(kidHash, input.kid, true);
        }

        emit GoogleKeyRegistryUpdated(updateHash, expectedNonce, update.keys.length);
    }

    function _requireGoogleKey(bytes calldata kid) internal view returns (bytes32 kidHash, bytes memory modulus) {
        kidHash = EfficientHash.calldataBytes(kid);
        Types.StoredGoogleKey storage key = _googleKeys[kidHash];

        if (key.modulus.length == 0) {
            revert GoogleKeyDoesNotExist(kidHash);
        }
        if (!key.enabled) {
            revert GoogleKeyDisabled(kidHash);
        }
        modulus = key.modulus;
        if (modulus.length != SigmaTranscript.RSA_BYTES || (uint8(modulus[SigmaTranscript.RSA_BYTES - 1]) & 1) == 0) {
            revert UnsupportedGoogleKey();
        }
    }

    function _validateKeys(Types.GoogleKeyInput[] calldata keys) internal pure {
        if (keys.length > MAX_GOOGLE_KEYS) {
            revert TooManyGoogleKeys(keys.length);
        }

        for (uint256 index = 0; index < keys.length; ++index) {
            Types.GoogleKeyInput calldata key = keys[index];
            uint256 kidLength = key.kid.length;

            if (kidLength == 0 || kidLength > MAX_KID_LEN) {
                revert InvalidGoogleKid();
            }

            for (uint256 kidIndex = 0; kidIndex < kidLength; ++kidIndex) {
                if (uint8(key.kid[kidIndex]) > 0x7f) {
                    revert InvalidGoogleKid();
                }
            }

            if (
                key.modulus.length != SigmaTranscript.RSA_BYTES || key.exponent != SigmaTranscript.RSA_EXPONENT
                    || (uint8(key.modulus[SigmaTranscript.RSA_BYTES - 1]) & 1) == 0
            ) {
                revert UnsupportedGoogleKey();
            }

            bytes32 kidHash = EfficientHash.calldataBytes(key.kid);
            for (uint256 previous = 0; previous < index; ++previous) {
                if (EfficientHash.calldataBytes(keys[previous].kid) == kidHash) {
                    revert DuplicateGoogleKid(kidHash);
                }
            }
        }
    }

    function _verifySignerSignature(bytes32 updateHash, Types.SignerSignature calldata signature) internal view {
        if (signature.v != 27 && signature.v != 28) {
            revert InvalidSignatureV(signature.v);
        }
        if (uint256(signature.s) == 0 || uint256(signature.s) > SECP256K1_HALF_ORDER) {
            revert InvalidSignatureS(signature.s);
        }

        address signer = ecrecover(updateHash, signature.v, signature.r, signature.s);

        if (signer != _googleKeyUpdateSigner) {
            revert InvalidSigner(signer);
        }
    }

    function _hashKeyRegistryUpdateStruct(Types.KeyRegistryUpdate calldata update)
        internal
        pure
        override
        returns (bytes32 result)
    {
        bytes32 typeHash = KEY_REGISTRY_UPDATE_TYPEHASH;
        bytes32 keysHash = _hashKeys(update.keys);
        uint256 nonce = update.nonce;
        uint256 deadline = update.deadline;

        assembly ("memory-safe") {
            // EIP-712 struct hash layout: typeHash || keysHash || nonce || deadline.
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), keysHash)
            mstore(add(ptr, 0x40), nonce)
            mstore(add(ptr, 0x60), deadline)
            result := keccak256(ptr, 0x80)
        }
    }

    function _hashKeys(Types.GoogleKeyInput[] calldata keys) private pure returns (bytes32 result) {
        uint256 keyCount = keys.length;
        uint256 byteLength = keyCount * 0x20;
        uint256 ptr;

        assembly ("memory-safe") {
            // Reserve one contiguous word per key hash before filling it in the Solidity loop below.
            ptr := mload(0x40)
            mstore(0x40, add(ptr, and(add(byteLength, 0x1f), not(0x1f))))
        }

        for (uint256 index = 0; index < keyCount; ++index) {
            bytes32 keyHash = _hashGoogleKeyInput(keys[index]);
            assembly ("memory-safe") {
                // Store keyHash at hashes[index] in the temporary contiguous array.
                mstore(add(ptr, mul(index, 0x20)), keyHash)
            }
        }

        assembly ("memory-safe") {
            // Dynamic-array EIP-712 hash: keccak256 over the packed sequence of element hashes.
            result := keccak256(ptr, byteLength)
        }
    }

    function _hashGoogleKeyInput(Types.GoogleKeyInput calldata key) private pure returns (bytes32 result) {
        bytes32 typeHash = GOOGLE_KEY_INPUT_TYPEHASH;
        bytes32 kidHash = EfficientHash.calldataBytes(key.kid);
        bytes32 modulusHash = EfficientHash.calldataBytes(key.modulus);
        uint32 exponent = key.exponent;

        assembly ("memory-safe") {
            // EIP-712 struct hash layout: typeHash || keccak(kid) || keccak(modulus) || exponent.
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), kidHash)
            mstore(add(ptr, 0x40), modulusHash)
            mstore(add(ptr, 0x60), exponent)
            result := keccak256(ptr, 0x80)
        }
    }

    function _containsKey(Types.GoogleKeyInput[] calldata keys, bytes32 kidHash) private pure returns (bool) {
        for (uint256 index = 0; index < keys.length; ++index) {
            if (EfficientHash.calldataBytes(keys[index].kid) == kidHash) {
                return true;
            }
        }

        return false;
    }
}
