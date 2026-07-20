// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {EmailEscrow} from "../src/EmailEscrow.sol";
import {
    CellDoesNotExist,
    GoogleKeyDisabled,
    InvalidClaimCount,
    InvalidJwtPayload,
    JwtExpired
} from "../src/errors/EmailEscrowErrors.sol";
import {SigmaVerifier} from "../src/libraries/SigmaVerifier.sol";
import {EmailEscrowTypes} from "../src/types/EmailEscrowTypes.sol";

interface EmailEscrowClaimVm {
    function addr(uint256 privateKey) external returns (address);
    function chainId(uint256 newChainId) external;
    function deal(address account, uint256 newBalance) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytesArray(string calldata json, string calldata key) external pure returns (bytes[] memory);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function prank(address account) external;
    function readFile(string calldata path) external view returns (string memory);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function store(address target, bytes32 slot, bytes32 value) external;
    function warp(uint256 newTimestamp) external;
}

contract ClaimMockERC20 {
    mapping(address account => uint256 balance) public balanceOf;
    mapping(address owner => mapping(address spender => uint256 allowance)) public allowance;

    event Approval(address indexed owner, address indexed spender, uint256 amount);
    event Transfer(address indexed from, address indexed to, uint256 amount);

    function mint(address account, uint256 amount) external {
        balanceOf[account] += amount;
        emit Transfer(address(0), account, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) public virtual returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "allowance");

        if (allowed != type(uint256).max) {
            allowance[from][msg.sender] = allowed - amount;
        }

        _transfer(from, to, amount);
        return true;
    }

    function _transfer(address from, address to, uint256 amount) internal {
        require(balanceOf[from] >= amount, "balance");

        balanceOf[from] -= amount;
        balanceOf[to] += amount;

        emit Transfer(from, to, amount);
    }
}

contract ClaimOutgoingFeeERC20 is ClaimMockERC20 {
    uint256 private constant FEE_BPS = 1_000;
    uint256 private constant BPS_DENOMINATOR = 10_000;

    function transfer(address to, uint256 amount) public override returns (bool) {
        uint256 fee = amount * FEE_BPS / BPS_DENOMINATOR;
        uint256 received = amount - fee;

        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += received;

        emit Transfer(msg.sender, to, received);
        emit Transfer(msg.sender, address(0), fee);

        return true;
    }
}

contract EmailEscrowClaimTest {
    EmailEscrowClaimVm private constant VM =
        EmailEscrowClaimVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant VECTOR_CHAIN_ID = 11_155_111;
    uint256 private constant VECTOR_NONCE = 7;
    uint256 private constant RELAY_FEE = 0.01 ether;
    uint256 private constant RELAY_FEE_TOP_UP = 0.02 ether;
    uint256 private constant NATIVE_AMOUNT = 1 ether;
    uint256 private constant TOKEN_AMOUNT = 500 ether;
    uint256 private constant JWT_EXPIRATION = 4_102_444_800;
    uint256 private constant KEY_SIGNER_PRIVATE_KEY = 0xA11CE;
    uint32 private constant RSA_EXPONENT = 65_537;

    address private constant VECTOR_CONTRACT = address(0xc0ffee254729296a45a3885639AC7E10F9d54979);
    address private constant SENDER = address(0xA11CE);
    address private constant RECIPIENT = address(0x1111111111111111111111111111111111111111);
    address private constant RELAYER = address(0x2222222222222222222222222222222222222222);
    address private constant ATTACKER_RECIPIENT = address(0x3333333333333333333333333333333333333333);
    address private constant TOP_UPPER = address(0xCAFE);

    bytes32 private constant EMAIL_HASH = 0x537e36a63466fc63a609f6599efc98c8752b5038c905f0ca86ac17f15cc63c45;
    bytes private constant GOOGLE_AUDIENCE = "371998750978-e37jv74nidepreqdn9p55j5ve7nv7pi0.apps.googleusercontent.com";
    EmailEscrow private escrow;
    ClaimMockERC20 private token;
    string private vectorJson;

    event CellClaimed(
        bytes32 indexed cellId,
        bytes32 indexed emailHash,
        address indexed recipient,
        address token,
        uint256 amount,
        address relayer,
        uint256 relayFee
    );

    function setUp() public {
        // forge-lint: disable-next-line(unsafe-cheatcode)
        VM.chainId(VECTOR_CHAIN_ID);
        // The vector fixture is committed under test-vectors and read-only in foundry.toml.
        // forge-lint: disable-next-line(unsafe-cheatcode)
        vectorJson = VM.readFile("../test-vectors/sigma-valid.json");

        EmailEscrow template = new EmailEscrow(_keySigner(), _initialAudiences());

        // The proof vector binds to VECTOR_CONTRACT, so mirror the runtime there for this test.
        // forge-lint: disable-next-line(unsafe-cheatcode)
        VM.etch(VECTOR_CONTRACT, address(template).code);

        escrow = EmailEscrow(VECTOR_CONTRACT);
        _storeKeySigner();
        _updateGoogleAudiences();
        _updateVectorGoogleKey(true);
        token = new ClaimMockERC20();

        VM.deal(SENDER, 100 ether);
        VM.deal(RECIPIENT, 0);
        VM.deal(RELAYER, 1 ether);
        VM.deal(ATTACKER_RECIPIENT, 0);
        VM.deal(TOP_UPPER, 1 ether);
        token.mint(SENDER, 10_000 ether);
    }

    function testClaimNativeWithVectorProof() public {
        bytes32 cellId = _createVectorCell();
        uint256 relayerBalanceBefore = RELAYER.balance;

        VM.expectEmit(true, true, true, true, address(escrow));
        emit CellClaimed(cellId, EMAIL_HASH, RECIPIENT, address(0), NATIVE_AMOUNT, RELAYER, RELAY_FEE);

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), _claims(cellId), RECIPIENT);
        assert(RECIPIENT.balance == NATIVE_AMOUNT);
        assert(RELAYER.balance == relayerBalanceBefore + RELAY_FEE);

        (bool exists,) = escrow.getCell(cellId);
        assert(!exists);
    }

    function testClaimNativeWithToppedUpRelayFeePaysFullBudget() public {
        bytes32 cellId = _createVectorCell();

        VM.prank(TOP_UPPER);
        escrow.topUpRelayFee{value: RELAY_FEE_TOP_UP}(cellId);

        uint256 relayerBalanceBefore = RELAYER.balance;

        VM.expectEmit(true, true, true, true, address(escrow));
        emit CellClaimed(
            cellId, EMAIL_HASH, RECIPIENT, address(0), NATIVE_AMOUNT, RELAYER, RELAY_FEE + RELAY_FEE_TOP_UP
        );

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), _claims(cellId), RECIPIENT);
        assert(RECIPIENT.balance == NATIVE_AMOUNT);
        assert(RELAYER.balance == relayerBalanceBefore + RELAY_FEE + RELAY_FEE_TOP_UP);

        (bool exists,) = escrow.getCell(cellId);
        assert(!exists);
    }

    function testClaimERC20WithVectorProof() public {
        _advanceEmailNonce(VECTOR_NONCE);

        VM.prank(SENDER);
        token.approve(address(escrow), TOKEN_AMOUNT);

        VM.prank(SENDER);
        bytes32 cellId = escrow.sendERC20{value: RELAY_FEE}(EMAIL_HASH, address(token), TOKEN_AMOUNT);
        assert(cellId == _cellId());

        uint256 relayerBalanceBefore = RELAYER.balance;

        VM.expectEmit(true, true, true, true, address(escrow));
        emit CellClaimed(cellId, EMAIL_HASH, RECIPIENT, address(token), TOKEN_AMOUNT, RELAYER, RELAY_FEE);

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), _claims(cellId), RECIPIENT);
        assert(token.balanceOf(RECIPIENT) == TOKEN_AMOUNT);
        assert(RELAYER.balance == relayerBalanceBefore + RELAY_FEE);

        (bool exists,) = escrow.getCell(cellId);
        assert(!exists);
    }

    function testChangedRecipientRejectsVectorProof() public {
        bytes32 cellId = _createVectorCell();

        VM.expectRevert(abi.encodeWithSelector(SigmaVerifier.SigmaProofVerificationFailed.selector, 0));

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), _claims(cellId), ATTACKER_RECIPIENT);
    }

    function testChangedRelayerRejectsVectorProof() public {
        bytes32 cellId = _createVectorCell();

        VM.expectRevert(abi.encodeWithSelector(SigmaVerifier.SigmaProofVerificationFailed.selector, 0));

        VM.prank(address(0x4444));
        escrow.claim(bytes(_kid()), _jwt(), _claims(cellId), RECIPIENT);
    }

    function testChangedCellRejectsVectorProof() public {
        bytes32 cellId = _createVectorCell();

        VM.prank(SENDER);
        bytes32 otherCellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);
        assert(otherCellId != cellId);

        VM.expectRevert(abi.encodeWithSelector(SigmaVerifier.SigmaProofVerificationFailed.selector, 0));

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), _claims(otherCellId), RECIPIENT);
    }

    function testClaimERC20WithOutgoingFeeTokenDeletesCell() public {
        ClaimOutgoingFeeERC20 feeToken = new ClaimOutgoingFeeERC20();
        feeToken.mint(SENDER, TOKEN_AMOUNT);
        _advanceEmailNonce(VECTOR_NONCE);

        VM.prank(SENDER);
        feeToken.approve(address(escrow), TOKEN_AMOUNT);

        VM.prank(SENDER);
        bytes32 cellId = escrow.sendERC20{value: RELAY_FEE}(EMAIL_HASH, address(feeToken), TOKEN_AMOUNT);
        assert(cellId == _cellId());

        uint256 expectedReceived = TOKEN_AMOUNT * 9_000 / 10_000;
        uint256 relayerBalanceBefore = RELAYER.balance;

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), _claims(cellId), RECIPIENT);

        (bool exists,) = escrow.getCell(cellId);
        assert(!exists);
        assert(feeToken.balanceOf(RECIPIENT) == expectedReceived);
        assert(feeToken.balanceOf(address(escrow)) == 0);
        assert(RELAYER.balance == relayerBalanceBefore + RELAY_FEE);
    }

    function testInvalidProofBlobLengthRejectsClaim() public {
        bytes32 cellId = _createVectorCell();
        EmailEscrowTypes.CellClaim[] memory claims = _claims(cellId);
        claims[0].proof = hex"01";

        VM.expectRevert(abi.encodeWithSelector(SigmaVerifier.InvalidProofElementLength.selector, 1));

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), claims, RECIPIENT);
    }

    function testReplayRejectsAfterCellDeletion() public {
        bytes32 cellId = _createVectorCell();

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), _claims(cellId), RECIPIENT);

        VM.expectRevert(abi.encodeWithSelector(CellDoesNotExist.selector, cellId));

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), _claims(cellId), RECIPIENT);
    }

    function testDisabledGoogleKeyRejectsClaim() public {
        bytes32 cellId = _createVectorCell();
        _updateVectorGoogleKey(false);

        VM.expectRevert(abi.encodeWithSelector(GoogleKeyDisabled.selector, keccak256(bytes(_kid()))));

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), _claims(cellId), RECIPIENT);
    }

    function testSeparateGoogleKeyRegistryUpdateThenClaim() public {
        bytes32 cellId = _createVectorCell();
        _updateVectorGoogleKey(false);

        EmailEscrowTypes.KeyRegistryUpdate memory update = _vectorGoogleKeyUpdate(true);
        EmailEscrowTypes.SignerSignature memory signature = _signature(update);
        uint256 relayerBalanceBefore = RELAYER.balance;

        escrow.updateGoogleKeyRegistry(update, signature);

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), _claims(cellId), RECIPIENT);
        assert(RECIPIENT.balance == NATIVE_AMOUNT);
        assert(RELAYER.balance == relayerBalanceBefore + RELAY_FEE);

        (bool exists,) = escrow.getCell(cellId);
        assert(!exists);
    }

    function testInvalidAudienceRejectsClaimBeforeProofVerification() public {
        EmailEscrowTypes.JwtPublicData memory jwt = _jwt();
        jwt.audLength = jwt.audLength - 1;

        VM.expectRevert(InvalidJwtPayload.selector);

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), jwt, _claims(_cellId()), RECIPIENT);
    }

    function testJwtExpirationAtCurrentTimestampRejectsClaim() public {
        bytes32 cellId = _createVectorCell();

        VM.warp(JWT_EXPIRATION);
        VM.expectRevert(abi.encodeWithSelector(JwtExpired.selector, JWT_EXPIRATION, JWT_EXPIRATION));

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), _claims(cellId), RECIPIENT);
    }

    function testClaimBatchCapRejectsOversizedBatch() public {
        EmailEscrowTypes.CellClaim[] memory claims = new EmailEscrowTypes.CellClaim[](escrow.MAX_CLAIMS() + 1);

        VM.expectRevert(abi.encodeWithSelector(InvalidClaimCount.selector, claims.length));

        VM.prank(RELAYER);
        escrow.claim(bytes(_kid()), _jwt(), claims, RECIPIENT);
    }

    function _createVectorCell() private returns (bytes32 cellId) {
        _advanceEmailNonce(VECTOR_NONCE);

        VM.prank(SENDER);
        cellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);

        assert(cellId == _cellId());
    }

    function _updateVectorGoogleKey(bool enabled) private {
        EmailEscrowTypes.KeyRegistryUpdate memory update = _vectorGoogleKeyUpdate(enabled);
        EmailEscrowTypes.SignerSignature memory signature = _signature(update);

        escrow.updateGoogleKeyRegistry(update, signature);
    }

    function _updateGoogleAudiences() private {
        bytes[] memory audiences = _initialAudiences();
        bytes32[] memory audienceHashes = _audienceHashes(audiences);
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, _audienceSignature(audienceHashes, nonce));
    }

    function _vectorGoogleKeyUpdate(bool enabled)
        private
        view
        returns (EmailEscrowTypes.KeyRegistryUpdate memory update)
    {
        update.keys = new EmailEscrowTypes.GoogleKeyInput[](enabled ? 1 : 0);
        if (enabled) {
            update.keys[0] =
                EmailEscrowTypes.GoogleKeyInput({kid: bytes(_kid()), modulus: _modulus(), exponent: RSA_EXPONENT});
        }
        update.nonce = escrow.keyRegistryNonce();
        update.deadline = block.timestamp + 1 days;
    }

    function _keySigner() private returns (address) {
        return VM.addr(KEY_SIGNER_PRIVATE_KEY);
    }

    function _storeKeySigner() private {
        // forge-lint: disable-next-line(unsafe-cheatcode)
        VM.store(VECTOR_CONTRACT, bytes32(0), bytes32(uint256(uint160(_keySigner()))));
    }

    function _signature(EmailEscrowTypes.KeyRegistryUpdate memory update)
        private
        returns (EmailEscrowTypes.SignerSignature memory signature)
    {
        (signature.v, signature.r, signature.s) = VM.sign(KEY_SIGNER_PRIVATE_KEY, escrow.hashKeyRegistryUpdate(update));
    }

    function _audienceSignature(bytes32[] memory audienceHashes, uint256 nonce)
        private
        returns (EmailEscrowTypes.SignerSignature memory signature)
    {
        (signature.v, signature.r, signature.s) =
            VM.sign(KEY_SIGNER_PRIVATE_KEY, escrow.hashGoogleAudienceHashesUpdate(audienceHashes, nonce));
    }

    function _audienceHashes(bytes[] memory audiences) private pure returns (bytes32[] memory audienceHashes) {
        audienceHashes = new bytes32[](audiences.length);
        for (uint256 index = 0; index < audiences.length; ++index) {
            audienceHashes[index] = keccak256(audiences[index]);
        }
    }

    function _advanceEmailNonce(uint256 targetNonce) private {
        for (uint256 index = 0; index < targetNonce; ++index) {
            VM.prank(SENDER);
            escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);
        }
    }

    function _claims(bytes32 cellId) private view returns (EmailEscrowTypes.CellClaim[] memory claims) {
        claims = new EmailEscrowTypes.CellClaim[](1);
        claims[0] = EmailEscrowTypes.CellClaim({cellId: cellId, proof: _proof()});
    }

    function _proof() private view returns (bytes memory proof) {
        bytes[] memory auts = VM.parseJsonBytesArray(vectorJson, ".expectedAbi.auts");
        bytes[] memory responses = VM.parseJsonBytesArray(vectorJson, ".expectedAbi.responses");
        proof = new bytes(4096);

        for (uint256 index = 0; index < 8; ++index) {
            _copyProofElement(proof, index * 256, auts[index]);
            _copyProofElement(proof, (8 + index) * 256, responses[index]);
        }
    }

    function _copyProofElement(bytes memory proof, uint256 proofOffset, bytes memory value) private pure {
        assert(value.length == 256);

        for (uint256 index = 0; index < 8; ++index) {
            assembly ("memory-safe") {
                mstore(
                    add(add(proof, 0x20), add(proofOffset, mul(index, 0x20))),
                    mload(add(add(value, 0x20), mul(index, 0x20)))
                )
            }
        }
    }

    function _jwt() private view returns (EmailEscrowTypes.JwtPublicData memory jwt) {
        jwt = EmailEscrowTypes.JwtPublicData({
            headerB64: bytes(VM.parseJsonString(vectorJson, ".expectedAbi.headerB64")),
            payloadB64: bytes(VM.parseJsonString(vectorJson, ".expectedAbi.payloadB64")),
            emailOffset: _u32(VM.parseJsonUint(vectorJson, ".jwtPayloadOffsets.emailOffset")),
            emailLength: _u32(VM.parseJsonUint(vectorJson, ".jwtPayloadOffsets.emailLength")),
            audOffset: _u32(VM.parseJsonUint(vectorJson, ".jwtPayloadOffsets.audOffset")),
            audLength: _u32(VM.parseJsonUint(vectorJson, ".jwtPayloadOffsets.audLength")),
            expOffset: _u32(VM.parseJsonUint(vectorJson, ".jwtPayloadOffsets.expOffset")),
            expLength: _u32(VM.parseJsonUint(vectorJson, ".jwtPayloadOffsets.expLength")),
            emailVerifiedOffset: _u32(VM.parseJsonUint(vectorJson, ".jwtPayloadOffsets.emailVerifiedOffset"))
        });
    }

    function _kid() private view returns (string memory) {
        return VM.parseJsonString(vectorJson, ".expectedAbi.kid");
    }

    function _modulus() private view returns (bytes memory) {
        return VM.parseJsonBytes(vectorJson, ".rsaModulus");
    }

    function _initialAudiences() private pure returns (bytes[] memory audiences) {
        audiences = new bytes[](1);
        audiences[0] = GOOGLE_AUDIENCE;
    }

    function _cellId() private view returns (bytes32 value) {
        bytes memory data = VM.parseJsonBytes(vectorJson, ".cellId");
        assert(data.length == 32);

        assembly ("memory-safe") {
            value := mload(add(data, 0x20))
        }
    }

    function _u32(uint256 value) private pure returns (uint32 result) {
        assert(value <= type(uint32).max);

        assembly ("memory-safe") {
            result := value
        }
    }
}
