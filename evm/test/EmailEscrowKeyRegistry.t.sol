// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {EmailEscrow} from "../src/EmailEscrow.sol";
import {
    DuplicateGoogleKid,
    InvalidGoogleAudience,
    InvalidGoogleAudienceCount,
    InvalidGoogleAudienceUpdateNonce,
    InvalidKeyRegistryNonce,
    InvalidSignatureS,
    InvalidSignatureV,
    InvalidSigner,
    TooManyGoogleKeys,
    UnsupportedGoogleKey
} from "../src/errors/EmailEscrowErrors.sol";
import {EmailEscrowTypes} from "../src/types/EmailEscrowTypes.sol";

interface EmailEscrowKeyRegistryVm {
    function addr(uint256 privateKey) external returns (address);
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter) external;
    function expectRevert(bytes calldata revertData) external;
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
}

contract EmailEscrowKeyRegistryTest {
    EmailEscrowKeyRegistryVm private constant VM =
        EmailEscrowKeyRegistryVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant SIGNER_PRIVATE_KEY = 0xA11CE;
    uint256 private constant SECOND_SIGNER_PRIVATE_KEY = 0xB0B;
    uint32 private constant RSA_EXPONENT = 65_537;

    string private constant KID = "test-google-key";
    bytes private constant GOOGLE_AUDIENCE = "371998750978-e37jv74nidepreqdn9p55j5ve7nv7pi0.apps.googleusercontent.com";
    bytes private constant PARTNER_AUDIENCE = "partner-client.apps.googleusercontent.com";

    EmailEscrow private escrow;

    event GoogleKeyUpdated(bytes32 indexed kidHash, bytes kid, bool enabled);
    event GoogleKeyRegistryUpdated(bytes32 indexed updateHash, uint256 indexed nonce, uint256 keyCount);
    event GoogleAudiencesUpdated(bytes32 indexed updateHash, uint256 audienceCount);
    event GoogleKeyUpdateSignerUpdated(address indexed oldSigner, address indexed newSigner);

    function setUp() public {
        escrow = new EmailEscrow(_signer(SIGNER_PRIVATE_KEY), _initialAudiences());
    }

    function testConstructorInitializesKeyUpdateSigner() public {
        assert(escrow.googleKeyUpdateSigner() == _signer(SIGNER_PRIVATE_KEY));
    }

    function testConstructorRejectsZeroKeyUpdateSigner() public {
        VM.expectRevert(abi.encodeWithSelector(InvalidSigner.selector, address(0)));

        new EmailEscrow(address(0), _initialAudiences());
    }

    function testSignedAudienceUpdateReplacesAudienceSet() public {
        bytes32[] memory audienceHashes = new bytes32[](2);
        audienceHashes[0] = keccak256(GOOGLE_AUDIENCE);
        audienceHashes[1] = keccak256(PARTNER_AUDIENCE);
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        bytes32 updateHash = escrow.hashGoogleAudienceHashesUpdate(audienceHashes, nonce);

        VM.expectEmit(true, false, false, true, address(escrow));
        emit GoogleAudiencesUpdated(updateHash, 2);

        escrow.updateGoogleAudienceHashes(
            audienceHashes, nonce, _audienceSignature(audienceHashes, nonce, SIGNER_PRIVATE_KEY)
        );

        assert(escrow.googleAudienceCount() == 2);
        assert(escrow.googleAudienceUpdateNonce() == 1);
        assert(escrow.isGoogleAudience(GOOGLE_AUDIENCE));
        assert(escrow.isGoogleAudience(PARTNER_AUDIENCE));

        bytes32[] memory replacement = new bytes32[](1);
        replacement[0] = keccak256(PARTNER_AUDIENCE);
        nonce = escrow.googleAudienceUpdateNonce();
        escrow.updateGoogleAudienceHashes(
            replacement, nonce, _audienceSignature(replacement, nonce, SIGNER_PRIVATE_KEY)
        );

        assert(escrow.googleAudienceCount() == 1);
        assert(escrow.googleAudienceUpdateNonce() == 2);
        assert(!escrow.isGoogleAudience(GOOGLE_AUDIENCE));
        assert(escrow.isGoogleAudience(PARTNER_AUDIENCE));
    }

    function testAudienceUpdateReplayRejects() public {
        bytes32[] memory audienceHashes = new bytes32[](1);
        audienceHashes[0] = keccak256(PARTNER_AUDIENCE);
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        EmailEscrowTypes.SignerSignature memory signature =
            _audienceSignature(audienceHashes, nonce, SIGNER_PRIVATE_KEY);

        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, signature);

        VM.expectRevert(abi.encodeWithSelector(InvalidGoogleAudienceUpdateNonce.selector, 1, nonce));

        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, signature);
    }

    function testAudienceUpdateWrongNonceRejects() public {
        bytes32[] memory audienceHashes = new bytes32[](1);
        audienceHashes[0] = keccak256(PARTNER_AUDIENCE);
        uint256 nonce = escrow.googleAudienceUpdateNonce() + 1;
        EmailEscrowTypes.SignerSignature memory signature =
            _audienceSignature(audienceHashes, nonce, SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(InvalidGoogleAudienceUpdateNonce.selector, 0, nonce));

        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, signature);
    }

    function testInvalidSignerRejectsAudienceUpdate() public {
        bytes32[] memory audienceHashes = new bytes32[](1);
        audienceHashes[0] = keccak256(PARTNER_AUDIENCE);
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        address invalidSigner = _signer(SECOND_SIGNER_PRIVATE_KEY);
        EmailEscrowTypes.SignerSignature memory signature =
            _audienceSignature(audienceHashes, nonce, SECOND_SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(InvalidSigner.selector, invalidSigner));

        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, signature);
    }

    function testEmptyAudienceUpdateRejects() public {
        bytes32[] memory audienceHashes = new bytes32[](0);
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        EmailEscrowTypes.SignerSignature memory signature =
            _audienceSignature(audienceHashes, nonce, SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(InvalidGoogleAudienceCount.selector, 0));

        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, signature);
    }

    function testDuplicateAudienceUpdateIsAccepted() public {
        bytes32[] memory audienceHashes = new bytes32[](2);
        audienceHashes[0] = keccak256(GOOGLE_AUDIENCE);
        audienceHashes[1] = keccak256(GOOGLE_AUDIENCE);
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        EmailEscrowTypes.SignerSignature memory signature =
            _audienceSignature(audienceHashes, nonce, SIGNER_PRIVATE_KEY);

        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, signature);

        assert(escrow.googleAudienceCount() == 2);
        assert(escrow.isGoogleAudience(GOOGLE_AUDIENCE));
    }

    function testZeroAudienceHashUpdateRejects() public {
        bytes32[] memory audienceHashes = new bytes32[](1);
        audienceHashes[0] = bytes32(0);
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        EmailEscrowTypes.SignerSignature memory signature =
            _audienceSignature(audienceHashes, nonce, SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(InvalidGoogleAudience.selector));

        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, signature);
    }

    function testTooManyAudiencesRejects() public {
        uint256 audienceCount = escrow.MAX_GOOGLE_AUDIENCES() + 1;
        bytes32[] memory audienceHashes = new bytes32[](audienceCount);
        for (uint256 index = 0; index < audienceCount; ++index) {
            audienceHashes[index] = keccak256(abi.encodePacked("audience-", index));
        }
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        EmailEscrowTypes.SignerSignature memory signature =
            _audienceSignature(audienceHashes, nonce, SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(InvalidGoogleAudienceCount.selector, audienceCount));

        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, signature);
    }

    function testSignedSignerUpdateRotatesCurrentSigner() public {
        address oldSigner = _signer(SIGNER_PRIVATE_KEY);
        address newSigner = _signer(SECOND_SIGNER_PRIVATE_KEY);

        VM.expectEmit(true, true, false, true, address(escrow));
        emit GoogleKeyUpdateSignerUpdated(oldSigner, newSigner);

        escrow.updateGoogleKeyUpdateSigner(newSigner, _signerUpdateSignature(newSigner, SIGNER_PRIVATE_KEY));

        assert(escrow.googleKeyUpdateSigner() == newSigner);

        EmailEscrowTypes.KeyRegistryUpdate memory update = _update(_enabledKey(), escrow.keyRegistryNonce());
        EmailEscrowTypes.SignerSignature memory oldSignature = _signature(update, SIGNER_PRIVATE_KEY);
        EmailEscrowTypes.SignerSignature memory newSignature = _signature(update, SECOND_SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(InvalidSigner.selector, oldSigner));
        escrow.updateGoogleKeyRegistry(update, oldSignature);

        escrow.updateGoogleKeyRegistry(update, newSignature);
        assert(escrow.keyRegistryNonce() == 1);
    }

    function testInvalidSignerRejectsSignerUpdate() public {
        address newSigner = _signer(SECOND_SIGNER_PRIVATE_KEY);
        EmailEscrowTypes.SignerSignature memory signature = _signerUpdateSignature(newSigner, SECOND_SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(InvalidSigner.selector, newSigner));

        escrow.updateGoogleKeyUpdateSigner(newSigner, signature);
    }

    function testZeroSignerUpdateRejects() public {
        EmailEscrowTypes.SignerSignature memory signature = _signerUpdateSignature(address(0), SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(InvalidSigner.selector, address(0)));

        escrow.updateGoogleKeyUpdateSigner(address(0), signature);
    }

    function testSignedRegistryUpdateStoresKeyAndIncrementsNonce() public {
        EmailEscrowTypes.KeyRegistryUpdate memory update = _update(_enabledKey(), escrow.keyRegistryNonce());
        bytes32 updateHash = escrow.hashKeyRegistryUpdate(update);
        bytes32 kidHash = keccak256(bytes(KID));

        VM.expectEmit(true, false, false, true, address(escrow));
        emit GoogleKeyUpdated(kidHash, bytes(KID), true);
        VM.expectEmit(true, true, false, true, address(escrow));
        emit GoogleKeyRegistryUpdated(updateHash, 0, 1);

        escrow.updateGoogleKeyRegistry(update, _signature(update, SIGNER_PRIVATE_KEY));

        (bool exists, EmailEscrowTypes.GoogleKey memory key) = escrow.getGoogleKey(bytes(KID));
        assert(exists);
        assert(key.enabled);
        assert(key.exponent == RSA_EXPONENT);
        assert(key.modulus.length == 256);
        assert(escrow.keyRegistryNonce() == 1);
    }

    function testSignedRegistryUpdateStoresMultipleKeysAndMatchesDigest() public {
        EmailEscrowTypes.GoogleKeyInput[] memory keys = new EmailEscrowTypes.GoogleKeyInput[](2);
        keys[0] = EmailEscrowTypes.GoogleKeyInput({kid: bytes(KID), modulus: _modulus(), exponent: RSA_EXPONENT});
        keys[1] = EmailEscrowTypes.GoogleKeyInput({
            kid: bytes(_secondKid()), modulus: _secondModulus(), exponent: RSA_EXPONENT
        });
        EmailEscrowTypes.KeyRegistryUpdate memory update = _update(keys, escrow.keyRegistryNonce());
        bytes32 updateHash = escrow.hashKeyRegistryUpdate(update);

        assert(updateHash == _expectedKeyRegistryUpdateDigest(update));

        escrow.updateGoogleKeyRegistry(update, _signature(update, SIGNER_PRIVATE_KEY));

        (bool firstExists, EmailEscrowTypes.GoogleKey memory firstKey) = escrow.getGoogleKey(bytes(KID));
        (bool secondExists, EmailEscrowTypes.GoogleKey memory secondKey) = escrow.getGoogleKey(bytes(_secondKid()));
        assert(firstExists);
        assert(secondExists);
        assert(firstKey.enabled);
        assert(secondKey.enabled);
        assert(firstKey.exponent == RSA_EXPONENT);
        assert(secondKey.exponent == RSA_EXPONENT);
        assert(firstKey.modulus.length == 256);
        assert(secondKey.modulus.length == 256);
        assert(escrow.activeGoogleKeyCount() == 2);
        assert(escrow.activeGoogleKeyHashAt(0) == keccak256(bytes(KID)));
        assert(escrow.activeGoogleKeyHashAt(1) == keccak256(bytes(_secondKid())));
        assert(escrow.keyRegistryNonce() == 1);
    }

    function testRegistryUpdateReplacesActiveSetAndDisablesRemovedKey() public {
        EmailEscrowTypes.KeyRegistryUpdate memory enableUpdate = _update(_enabledKey(), escrow.keyRegistryNonce());
        escrow.updateGoogleKeyRegistry(enableUpdate, _signature(enableUpdate, SIGNER_PRIVATE_KEY));

        EmailEscrowTypes.GoogleKeyInput[] memory noKeys = new EmailEscrowTypes.GoogleKeyInput[](0);
        EmailEscrowTypes.KeyRegistryUpdate memory replaceUpdate = _update(noKeys, escrow.keyRegistryNonce());
        escrow.updateGoogleKeyRegistry(replaceUpdate, _signature(replaceUpdate, SIGNER_PRIVATE_KEY));

        (bool exists, EmailEscrowTypes.GoogleKey memory key) = escrow.getGoogleKey(bytes(KID));
        assert(exists);
        assert(!key.enabled);
        assert(key.exponent == RSA_EXPONENT);
        assert(key.modulus.length == 256);
        assert(escrow.keyRegistryNonce() == 2);
        assert(escrow.activeGoogleKeyCount() == 0);
    }

    function testInvalidNonceRejectsRegistryUpdate() public {
        EmailEscrowTypes.KeyRegistryUpdate memory update = _update(_enabledKey(), 1);
        EmailEscrowTypes.SignerSignature memory signature = _signature(update, SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(InvalidKeyRegistryNonce.selector, 0, 1));

        escrow.updateGoogleKeyRegistry(update, signature);
    }

    function testInvalidSignerRejectsRegistryUpdate() public {
        EmailEscrowTypes.KeyRegistryUpdate memory update = _update(_enabledKey(), escrow.keyRegistryNonce());
        address invalidSigner = _signer(SECOND_SIGNER_PRIVATE_KEY);
        EmailEscrowTypes.SignerSignature memory signature = _signature(update, SECOND_SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(InvalidSigner.selector, invalidSigner));

        escrow.updateGoogleKeyRegistry(update, signature);
    }

    function testInvalidEnabledKeyRejectsRegistryUpdate() public {
        EmailEscrowTypes.GoogleKeyInput[] memory keys = new EmailEscrowTypes.GoogleKeyInput[](1);
        keys[0] = EmailEscrowTypes.GoogleKeyInput({kid: bytes(KID), modulus: hex"01", exponent: RSA_EXPONENT});
        EmailEscrowTypes.KeyRegistryUpdate memory update = _update(keys, escrow.keyRegistryNonce());
        EmailEscrowTypes.SignerSignature memory signature = _signature(update, SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(UnsupportedGoogleKey.selector));

        escrow.updateGoogleKeyRegistry(update, signature);
    }

    function testEvenModulusRejectsRegistryUpdate() public {
        bytes memory modulus = _modulus();
        modulus[255] = 0x02;
        EmailEscrowTypes.GoogleKeyInput[] memory keys = new EmailEscrowTypes.GoogleKeyInput[](1);
        keys[0] = EmailEscrowTypes.GoogleKeyInput({kid: bytes(KID), modulus: modulus, exponent: RSA_EXPONENT});
        EmailEscrowTypes.KeyRegistryUpdate memory update = _update(keys, escrow.keyRegistryNonce());
        EmailEscrowTypes.SignerSignature memory signature = _signature(update, SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(UnsupportedGoogleKey.selector));

        escrow.updateGoogleKeyRegistry(update, signature);
    }

    function testDuplicateKidRejectsRegistryUpdate() public {
        EmailEscrowTypes.GoogleKeyInput[] memory keys = new EmailEscrowTypes.GoogleKeyInput[](2);
        keys[0] = EmailEscrowTypes.GoogleKeyInput({kid: bytes(KID), modulus: _modulus(), exponent: RSA_EXPONENT});
        keys[1] = EmailEscrowTypes.GoogleKeyInput({kid: bytes(KID), modulus: _modulus(), exponent: RSA_EXPONENT});
        EmailEscrowTypes.KeyRegistryUpdate memory update = _update(keys, escrow.keyRegistryNonce());
        EmailEscrowTypes.SignerSignature memory signature = _signature(update, SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(DuplicateGoogleKid.selector, keccak256(bytes(KID))));

        escrow.updateGoogleKeyRegistry(update, signature);
    }

    function testTooManyKeysRejectsRegistryUpdate() public {
        uint256 keyCount = escrow.MAX_GOOGLE_KEYS() + 1;
        EmailEscrowTypes.GoogleKeyInput[] memory keys = new EmailEscrowTypes.GoogleKeyInput[](keyCount);
        for (uint256 index = 0; index < keyCount; ++index) {
            bytes memory kid = abi.encodePacked("key-", index);
            keys[index] = EmailEscrowTypes.GoogleKeyInput({kid: kid, modulus: _modulus(), exponent: RSA_EXPONENT});
        }
        EmailEscrowTypes.KeyRegistryUpdate memory update = _update(keys, escrow.keyRegistryNonce());
        EmailEscrowTypes.SignerSignature memory signature = _signature(update, SIGNER_PRIVATE_KEY);

        VM.expectRevert(abi.encodeWithSelector(TooManyGoogleKeys.selector, keyCount));

        escrow.updateGoogleKeyRegistry(update, signature);
    }

    function testNonCanonicalSignatureRejectsRegistryUpdate() public {
        EmailEscrowTypes.KeyRegistryUpdate memory update = _update(_enabledKey(), escrow.keyRegistryNonce());
        EmailEscrowTypes.SignerSignature memory signature = _signature(update, SIGNER_PRIVATE_KEY);
        signature.v = 29;

        VM.expectRevert(abi.encodeWithSelector(InvalidSignatureV.selector, 29));

        escrow.updateGoogleKeyRegistry(update, signature);
    }

    function testHighSSignatureRejectsRegistryUpdate() public {
        EmailEscrowTypes.KeyRegistryUpdate memory update = _update(_enabledKey(), escrow.keyRegistryNonce());
        EmailEscrowTypes.SignerSignature memory signature = _signature(update, SIGNER_PRIVATE_KEY);
        signature.s = bytes32(type(uint256).max);

        VM.expectRevert(abi.encodeWithSelector(InvalidSignatureS.selector, signature.s));

        escrow.updateGoogleKeyRegistry(update, signature);
    }

    function _update(EmailEscrowTypes.GoogleKeyInput[] memory keys, uint256 nonce)
        private
        view
        returns (EmailEscrowTypes.KeyRegistryUpdate memory update)
    {
        update = EmailEscrowTypes.KeyRegistryUpdate({keys: keys, nonce: nonce, deadline: block.timestamp + 1 days});
    }

    function _enabledKey() private pure returns (EmailEscrowTypes.GoogleKeyInput[] memory keys) {
        keys = new EmailEscrowTypes.GoogleKeyInput[](1);
        keys[0] = EmailEscrowTypes.GoogleKeyInput({kid: bytes(KID), modulus: _modulus(), exponent: RSA_EXPONENT});
    }

    function _signature(EmailEscrowTypes.KeyRegistryUpdate memory update, uint256 privateKey)
        private
        returns (EmailEscrowTypes.SignerSignature memory signature)
    {
        (signature.v, signature.r, signature.s) = VM.sign(privateKey, escrow.hashKeyRegistryUpdate(update));
    }

    function _audienceSignature(bytes32[] memory audienceHashes, uint256 nonce, uint256 privateKey)
        private
        returns (EmailEscrowTypes.SignerSignature memory signature)
    {
        (signature.v, signature.r, signature.s) =
            VM.sign(privateKey, escrow.hashGoogleAudienceHashesUpdate(audienceHashes, nonce));
    }

    function _signerUpdateSignature(address newSigner, uint256 privateKey)
        private
        returns (EmailEscrowTypes.SignerSignature memory signature)
    {
        (signature.v, signature.r, signature.s) = VM.sign(privateKey, escrow.hashGoogleKeyUpdateSignerUpdate(newSigner));
    }

    function _signer(uint256 privateKey) private returns (address) {
        return VM.addr(privateKey);
    }

    function _initialAudiences() private pure returns (bytes[] memory audiences) {
        audiences = new bytes[](1);
        audiences[0] = GOOGLE_AUDIENCE;
    }

    function _expectedKeyRegistryUpdateDigest(EmailEscrowTypes.KeyRegistryUpdate memory update)
        private
        view
        returns (bytes32)
    {
        bytes32 firstKeyHash = _expectedGoogleKeyInputHash(update.keys[0]);
        bytes32 secondKeyHash = _expectedGoogleKeyInputHash(update.keys[1]);
        bytes32 keysHash = keccak256(abi.encodePacked(firstKeyHash, secondKeyHash));
        bytes32 structHash =
            keccak256(abi.encode(escrow.KEY_REGISTRY_UPDATE_TYPEHASH(), keysHash, update.nonce, update.deadline));

        return keccak256(abi.encodePacked(hex"1901", escrow.domainSeparator(), structHash));
    }

    function _expectedGoogleKeyInputHash(EmailEscrowTypes.GoogleKeyInput memory key) private view returns (bytes32) {
        return keccak256(
            abi.encode(escrow.GOOGLE_KEY_INPUT_TYPEHASH(), keccak256(key.kid), keccak256(key.modulus), key.exponent)
        );
    }

    function _modulus() private pure returns (bytes memory modulus) {
        modulus = new bytes(256);
        modulus[0] = 0xf9;
        modulus[255] = 0x01;
    }

    function _secondKid() private pure returns (string memory) {
        return "second-test-google-key";
    }

    function _secondModulus() private pure returns (bytes memory modulus) {
        modulus = new bytes(256);
        modulus[0] = 0xe7;
        modulus[255] = 0x03;
    }
}
