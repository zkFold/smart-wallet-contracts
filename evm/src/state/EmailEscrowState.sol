// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {InvalidGoogleAudience, InvalidGoogleAudienceCount} from "../errors/EmailEscrowErrors.sol";
import {CellId} from "../libraries/CellId.sol";
import {EfficientHash} from "../libraries/EfficientHash.sol";
import {Eip712Digest} from "../libraries/Eip712Digest.sol";
import {SigmaTranscript} from "../libraries/SigmaTranscript.sol";
import {EmailEscrowTypes as Types} from "../types/EmailEscrowTypes.sol";

abstract contract EmailEscrowState {
    address public constant NATIVE_TOKEN = address(0);
    // Cell ids must not collide with ordinary keccak(emailHash, nonce) uses outside this protocol.
    bytes32 public constant CELL_ID_DOMAIN_HASH = keccak256(bytes("zkFold.smart-wallet-v2.cell-id.v1"));
    uint256 public constant MAX_CLAIMS = 5;
    uint256 public constant MAX_KID_LEN = 128;
    uint256 public constant MAX_GOOGLE_KEYS = 16;
    uint256 public constant MAX_GOOGLE_AUDIENCES = 256;
    uint256 internal constant REFUND_TIMEOUT_SECONDS = 7 days;

    bytes32 public constant GOOGLE_KEY_INPUT_TYPEHASH =
        keccak256("GoogleKeyInput(bytes kid,bytes modulus,uint32 exponent)");
    bytes32 public constant KEY_REGISTRY_UPDATE_TYPEHASH =
        keccak256("KeyRegistryUpdate(bytes32 keysHash,uint256 nonce,uint256 deadline)");
    bytes32 public constant GOOGLE_AUDIENCES_UPDATE_TYPEHASH =
        keccak256("GoogleAudiencesUpdate(bytes32 audienceHashesHash,uint256 nonce)");
    bytes32 public constant GOOGLE_KEY_UPDATE_SIGNER_UPDATE_TYPEHASH =
        keccak256("GoogleKeyUpdateSignerUpdate(address newSigner)");
    bytes32 internal constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant EIP712_NAME_HASH = keccak256("zkFold Smart Wallet v2");
    bytes32 internal constant EIP712_VERSION_HASH = keccak256("1");
    uint256 internal constant SECP256K1_HALF_ORDER = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    address internal _googleKeyUpdateSigner;

    mapping(bytes32 emailHash => uint256 nonce) public perEmailCounter;

    mapping(bytes32 cellId => Types.Cell cell) internal _cells;

    mapping(bytes32 kidHash => Types.StoredGoogleKey key) internal _googleKeys;
    bytes32[] internal _activeGoogleKeyHashes;

    // Audience replacement is represented by an epoch so claims stay O(1) regardless of the audience set size.
    mapping(bytes32 audienceHash => uint256 epoch) internal _googleAudienceEpochs;
    uint256 internal _googleAudienceEpoch;
    uint256 internal _googleAudienceCount;

    uint256 public keyRegistryNonce;
    uint256 public googleAudienceUpdateNonce;

    event CellCreated(
        bytes32 indexed cellId,
        bytes32 indexed emailHash,
        address indexed sender,
        uint256 nonce,
        address token,
        uint256 amount,
        uint256 relayFee
    );

    event CellClaimed(
        bytes32 indexed cellId,
        bytes32 indexed emailHash,
        address indexed recipient,
        address token,
        uint256 amount,
        address relayer,
        uint256 relayFee
    );

    event CellRefunded(
        bytes32 indexed cellId,
        bytes32 indexed emailHash,
        address indexed sender,
        address token,
        uint256 amount,
        uint256 relayFee
    );

    event RelayFeeToppedUp(
        bytes32 indexed cellId, bytes32 indexed emailHash, address indexed payer, uint256 amount, uint256 relayFee
    );

    event GoogleKeyUpdated(bytes32 indexed kidHash, bytes kid, bool enabled);
    event GoogleKeyRegistryUpdated(bytes32 indexed updateHash, uint256 indexed nonce, uint256 keyCount);
    event GoogleAudiencesUpdated(bytes32 indexed updateHash, uint256 audienceCount);
    event GoogleKeyUpdateSignerUpdated(address indexed oldSigner, address indexed newSigner);

    function version() external pure returns (string memory) {
        return "0.1.0";
    }

    function googleKeyUpdateSigner() external view returns (address) {
        return _googleKeyUpdateSigner;
    }

    function googleAudienceCount() external view returns (uint256) {
        return _googleAudienceCount;
    }

    function isGoogleAudience(bytes calldata audience) external view returns (bool) {
        return _isGoogleAudienceHash(EfficientHash.calldataBytes(audience));
    }

    function refundTimeout() external pure returns (uint256) {
        return REFUND_TIMEOUT_SECONDS;
    }

    function getCell(bytes32 cellId) external view returns (bool exists, Types.Cell memory cell) {
        cell = _cells[cellId];
        exists = cell.amount != 0;
    }

    function getGoogleKey(bytes calldata kid) external view returns (bool exists, Types.GoogleKey memory key) {
        bytes32 kidHash = EfficientHash.calldataBytes(kid);
        Types.StoredGoogleKey storage storedKey = _googleKeys[kidHash];
        exists = storedKey.modulus.length != 0;
        key = Types.GoogleKey({
            enabled: storedKey.enabled, modulus: storedKey.modulus, exponent: uint32(SigmaTranscript.RSA_EXPONENT)
        });
    }

    function activeGoogleKeyCount() external view returns (uint256) {
        return _activeGoogleKeyHashes.length;
    }

    function activeGoogleKeyHashAt(uint256 index) external view returns (bytes32) {
        return _activeGoogleKeyHashes[index];
    }

    function domainSeparator() public view returns (bytes32 separator) {
        separator = Eip712Digest.domainSeparator(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH);
    }

    function hashKeyRegistryUpdate(Types.KeyRegistryUpdate calldata update) public view returns (bytes32 digest) {
        bytes32 structHash = _hashKeyRegistryUpdateStruct(update);
        digest = _hashTypedData(structHash);
    }

    function hashGoogleAudienceHashesUpdate(bytes32[] calldata audienceHashes, uint256 nonce)
        public
        view
        returns (bytes32 digest)
    {
        bytes32 structHash =
            Eip712Digest.hashAudienceUpdateStruct(GOOGLE_AUDIENCES_UPDATE_TYPEHASH, audienceHashes, nonce);
        digest = _hashTypedData(structHash);
    }

    function hashGoogleKeyUpdateSignerUpdate(address newSigner) public view returns (bytes32 digest) {
        bytes32 structHash = Eip712Digest.hashSignerUpdateStruct(GOOGLE_KEY_UPDATE_SIGNER_UPDATE_TYPEHASH, newSigner);
        digest = _hashTypedData(structHash);
    }

    function computeCellId(bytes32 emailHash, uint256 nonce) public pure returns (bytes32) {
        return CellId.compute(CELL_ID_DOMAIN_HASH, emailHash, nonce);
    }

    function _hashTypedData(bytes32 structHash) internal view returns (bytes32 digest) {
        digest = Eip712Digest.hashTypedData(domainSeparator(), structHash);
    }

    function _initializeGoogleAudiences(bytes[] memory audiences) internal {
        _validateGoogleAudienceCount(audiences.length);
        uint256 audienceEpoch = _nextGoogleAudienceEpoch();
        _googleAudienceCount = audiences.length;

        for (uint256 index = 0; index < audiences.length; ++index) {
            bytes memory audience = audiences[index];
            if (audience.length == 0) {
                revert InvalidGoogleAudience();
            }

            _googleAudienceEpochs[EfficientHash.memoryBytes(audience)] = audienceEpoch;
        }
    }

    function _replaceGoogleAudienceHashes(bytes32[] calldata audienceHashes) internal {
        _validateGoogleAudienceCount(audienceHashes.length);
        uint256 audienceEpoch = _nextGoogleAudienceEpoch();
        _googleAudienceCount = audienceHashes.length;

        for (uint256 index = 0; index < audienceHashes.length; ++index) {
            bytes32 audienceHash = audienceHashes[index];
            if (audienceHash == bytes32(0)) {
                revert InvalidGoogleAudience();
            }

            _googleAudienceEpochs[audienceHash] = audienceEpoch;
        }
    }

    function _isGoogleAudienceHash(bytes32 audienceHash) internal view returns (bool) {
        return _googleAudienceEpochs[audienceHash] == _googleAudienceEpoch;
    }

    function _nextGoogleAudienceEpoch() private returns (uint256 audienceEpoch) {
        audienceEpoch = _googleAudienceEpoch + 1;
        _googleAudienceEpoch = audienceEpoch;
    }

    function _validateGoogleAudienceCount(uint256 count) internal pure {
        if (count == 0 || count > MAX_GOOGLE_AUDIENCES) {
            revert InvalidGoogleAudienceCount(count);
        }
    }

    function _hashKeyRegistryUpdateStruct(Types.KeyRegistryUpdate calldata update)
        internal
        pure
        virtual
        returns (bytes32 result);
}
