// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {EmailEscrow} from "../src/EmailEscrow.sol";
import {EmailEscrowTypes} from "../src/types/EmailEscrowTypes.sol";

interface EmailEscrowGasVm {
    function addr(uint256 privateKey) external returns (address);
    function chainId(uint256 newChainId) external;
    function deal(address account, uint256 newBalance) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytesArray(string calldata json, string calldata key) external pure returns (bytes[] memory);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function pauseGasMetering() external;
    function prank(address account) external;
    function readFile(string calldata path) external view returns (string memory);
    function resumeGasMetering() external;
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function startPrank(address account) external;
    function stopPrank() external;
    function store(address target, bytes32 slot, bytes32 value) external;
}

contract GasMockERC20 {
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

    function transfer(address to, uint256 amount) external returns (bool) {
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

    function _transfer(address from, address to, uint256 amount) private {
        require(balanceOf[from] >= amount, "balance");

        balanceOf[from] -= amount;
        balanceOf[to] += amount;

        emit Transfer(from, to, amount);
    }
}

contract EmailEscrowGasBenchmarkTest {
    EmailEscrowGasVm private constant VM = EmailEscrowGasVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant VECTOR_CHAIN_ID = 11_155_111;
    uint256 private constant VECTOR_NONCE = 7;
    uint256 private constant MAX_CLAIM_COUNT = 5;
    uint256 private constant RELAY_FEE = 0.01 ether;
    uint256 private constant NATIVE_AMOUNT = 1 ether;
    uint256 private constant TOKEN_AMOUNT = 500 ether;
    uint256 private constant KEY_SIGNER_PRIVATE_KEY = 0xA11CE;
    uint32 private constant RSA_EXPONENT = 65_537;

    address private constant VECTOR_CONTRACT = address(0xc0ffee254729296a45a3885639AC7E10F9d54979);
    address private constant SENDER = address(0xA11CE);
    address private constant RECIPIENT = address(0x1111111111111111111111111111111111111111);
    address private constant RELAYER = address(0x2222222222222222222222222222222222222222);

    bytes32 private constant EMAIL_HASH = 0x537e36a63466fc63a609f6599efc98c8752b5038c905f0ca86ac17f15cc63c45;
    bytes private constant GOOGLE_AUDIENCE = "371998750978-e37jv74nidepreqdn9p55j5ve7nv7pi0.apps.googleusercontent.com";

    event RelayGasEstimateMeasured(
        string path,
        uint256 claimCount,
        uint256 transactionGasUnits,
        uint256 backendBufferedGasUnits,
        uint256 perCellBufferedGasUnits,
        uint256 calldataLength
    );

    EmailEscrow private escrow;
    GasMockERC20 private token;
    string private vectorJson;

    function setUp() public {
        VM.chainId(VECTOR_CHAIN_ID);
        // forge-lint: disable-next-line(unsafe-cheatcode)
        vectorJson = VM.readFile("../test-vectors/sigma-valid.json");

        EmailEscrow template = new EmailEscrow(_keySigner(), _initialAudiences());
        VM.etch(VECTOR_CONTRACT, address(template).code);

        escrow = EmailEscrow(VECTOR_CONTRACT);
        _storeKeySigner();
        _updateGoogleAudiences(1);
        token = new GasMockERC20();

        VM.deal(SENDER, 100 ether);
        VM.deal(RECIPIENT, 0);
        VM.deal(RELAYER, 1 ether);
        token.mint(SENDER, 10_000 ether);

        _updateVectorGoogleKey(true);
        assert(escrow.MAX_CLAIMS() == MAX_CLAIM_COUNT);
    }

    function testRelayGasEstimateClaimNativeSingleCell() public {
        VM.pauseGasMetering();
        _createVectorNativeCells(1);
        EmailEscrowTypes.CellClaim[] memory claims = _batchClaims(1);

        _measureClaimRelayGasEstimate("claim native single cell", claims);
    }

    function testRelayGasEstimateClaimNativeSingleCellWith64Audiences() public {
        VM.pauseGasMetering();
        _updateGoogleAudiences(64);
        _createVectorNativeCells(1);
        EmailEscrowTypes.CellClaim[] memory claims = _batchClaims(1);

        _measureClaimRelayGasEstimate("claim native single cell 64 audiences", claims);
    }

    function testRelayGasEstimateClaimNativeSingleCellWith256Audiences() public {
        VM.pauseGasMetering();
        _updateGoogleAudiences(256);
        _createVectorNativeCells(1);
        EmailEscrowTypes.CellClaim[] memory claims = _batchClaims(1);

        _measureClaimRelayGasEstimate("claim native single cell 256 audiences", claims);
    }

    function testRelayGasEstimateClaimNativeTwoCells() public {
        VM.pauseGasMetering();
        _createVectorNativeCells(2);
        EmailEscrowTypes.CellClaim[] memory claims = _batchClaims(2);

        _measureClaimRelayGasEstimate("claim native two cells", claims);
    }

    function testRelayGasEstimateClaimNativeMaxCells() public {
        VM.pauseGasMetering();
        _createVectorNativeCells(MAX_CLAIM_COUNT);
        EmailEscrowTypes.CellClaim[] memory claims = _batchClaims(MAX_CLAIM_COUNT);

        _measureClaimRelayGasEstimate("claim native max cells", claims);
    }

    function testRelayGasEstimateClaimERC20SingleCell() public {
        VM.pauseGasMetering();
        _createVectorErc20Cells(1);
        EmailEscrowTypes.CellClaim[] memory claims = _batchClaims(1);

        _measureClaimRelayGasEstimate("claim erc20 single cell", claims);
    }

    function testRelayGasEstimateClaimERC20TwoCells() public {
        VM.pauseGasMetering();
        _createVectorErc20Cells(2);
        EmailEscrowTypes.CellClaim[] memory claims = _batchClaims(2);

        _measureClaimRelayGasEstimate("claim erc20 two cells", claims);
    }

    function testRelayGasEstimateClaimERC20MaxCells() public {
        VM.pauseGasMetering();
        _createVectorErc20Cells(MAX_CLAIM_COUNT);
        EmailEscrowTypes.CellClaim[] memory claims = _batchClaims(MAX_CLAIM_COUNT);

        _measureClaimRelayGasEstimate("claim erc20 max cells", claims);
    }

    function testGasEstimateUpdateGoogleAudienceHashesMax() public {
        VM.pauseGasMetering();
        bytes32[] memory audienceHashes = _audienceHashes(_audiences(256));
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        EmailEscrowTypes.SignerSignature memory signature = _audienceSignature(audienceHashes, nonce);

        VM.resumeGasMetering();
        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, signature);
        VM.pauseGasMetering();

        assert(escrow.googleAudienceCount() == 256);
    }

    function testGasEstimateUpdateGoogleAudienceHashesMaxToMax() public {
        VM.pauseGasMetering();
        bytes32[] memory audienceHashes = _audienceHashes(_audiences(256));
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, _audienceSignature(audienceHashes, nonce));
        bytes32[] memory replacementHashes = _audienceHashes(_audiences(256));
        nonce = escrow.googleAudienceUpdateNonce();
        EmailEscrowTypes.SignerSignature memory signature = _audienceSignature(replacementHashes, nonce);

        VM.resumeGasMetering();
        escrow.updateGoogleAudienceHashes(replacementHashes, nonce, signature);
        VM.pauseGasMetering();

        assert(escrow.googleAudienceCount() == 256);
    }

    function testGasEstimateUpdateGoogleAudienceHashesMaxToDifferentMax() public {
        VM.pauseGasMetering();
        bytes32[] memory audienceHashes = _audienceHashes(_audiences(256));
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, _audienceSignature(audienceHashes, nonce));
        bytes32[] memory replacementHashes = _audienceHashes(_prefixedAudiences(256, "replacement-"));
        nonce = escrow.googleAudienceUpdateNonce();
        EmailEscrowTypes.SignerSignature memory signature = _audienceSignature(replacementHashes, nonce);

        VM.resumeGasMetering();
        escrow.updateGoogleAudienceHashes(replacementHashes, nonce, signature);
        VM.pauseGasMetering();

        assert(escrow.googleAudienceCount() == 256);
    }

    function _createVectorNativeCells(uint256 count) private {
        bytes[] memory expectedCellIds = _batchCellIds();
        assert(count > 0 && count <= expectedCellIds.length);
        _advanceEmailNonce(VECTOR_NONCE);

        for (uint256 index = 0; index < count; ++index) {
            VM.prank(SENDER);
            bytes32 cellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);
            assert(cellId == _bytesToBytes32(expectedCellIds[index]));
        }
    }

    function _createVectorErc20Cells(uint256 count) private {
        bytes[] memory expectedCellIds = _batchCellIds();
        assert(count > 0 && count <= expectedCellIds.length);
        _advanceEmailNonce(VECTOR_NONCE);

        VM.startPrank(SENDER);
        token.approve(address(escrow), TOKEN_AMOUNT * count);
        for (uint256 index = 0; index < count; ++index) {
            bytes32 cellId = escrow.sendERC20{value: RELAY_FEE}(EMAIL_HASH, address(token), TOKEN_AMOUNT);
            assert(cellId == _bytesToBytes32(expectedCellIds[index]));
        }
        VM.stopPrank();
    }

    function _advanceEmailNonce(uint256 targetNonce) private {
        for (uint256 index = 0; index < targetNonce; ++index) {
            VM.prank(SENDER);
            escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);
        }
    }

    function _updateVectorGoogleKey(bool enabled) private {
        EmailEscrowTypes.KeyRegistryUpdate memory update = _vectorGoogleKeyUpdate(enabled);
        EmailEscrowTypes.SignerSignature memory signature = _signature(update);

        escrow.updateGoogleKeyRegistry(update, signature);
    }

    function _updateGoogleAudiences(uint256 count) private {
        bytes[] memory audiences = _audiences(count);
        bytes32[] memory audienceHashes = _audienceHashes(audiences);
        uint256 nonce = escrow.googleAudienceUpdateNonce();
        escrow.updateGoogleAudienceHashes(audienceHashes, nonce, _audienceSignature(audienceHashes, nonce));
    }

    function _vectorGoogleKeyUpdate(bool enabled)
        private
        view
        returns (EmailEscrowTypes.KeyRegistryUpdate memory update)
    {
        return _googleKeyUpdateFor(escrow, enabled);
    }

    function _googleKeyUpdateFor(EmailEscrow target, bool enabled)
        private
        view
        returns (EmailEscrowTypes.KeyRegistryUpdate memory update)
    {
        update.keys = new EmailEscrowTypes.GoogleKeyInput[](enabled ? 1 : 0);
        if (enabled) {
            update.keys[0] =
                EmailEscrowTypes.GoogleKeyInput({kid: bytes(_kid()), modulus: _modulus(), exponent: RSA_EXPONENT});
        }
        update.nonce = target.keyRegistryNonce();
        update.deadline = block.timestamp + 1 days;
    }

    function _signature(EmailEscrowTypes.KeyRegistryUpdate memory update)
        private
        returns (EmailEscrowTypes.SignerSignature memory signature)
    {
        return _signatureFor(escrow, update);
    }

    function _audienceSignature(bytes32[] memory audienceHashes, uint256 nonce)
        private
        returns (EmailEscrowTypes.SignerSignature memory signature)
    {
        (signature.v, signature.r, signature.s) =
            VM.sign(KEY_SIGNER_PRIVATE_KEY, escrow.hashGoogleAudienceHashesUpdate(audienceHashes, nonce));
    }

    function _batchClaims(uint256 count) private view returns (EmailEscrowTypes.CellClaim[] memory claims) {
        bytes[] memory cellIds = _batchCellIds();
        bytes[] memory proofBlobs = VM.parseJsonBytesArray(vectorJson, ".batchClaims.fiveCells.proofBlobs");
        assert(count > 0 && count <= cellIds.length && count <= proofBlobs.length);

        claims = new EmailEscrowTypes.CellClaim[](count);
        for (uint256 index = 0; index < count; ++index) {
            assert(proofBlobs[index].length == 4096);
            claims[index] =
                EmailEscrowTypes.CellClaim({cellId: _bytesToBytes32(cellIds[index]), proof: proofBlobs[index]});
        }
    }

    function _measureClaimRelayGasEstimate(string memory path, EmailEscrowTypes.CellClaim[] memory claims) private {
        bytes memory kid = bytes(_kid());
        EmailEscrowTypes.JwtPublicData memory jwt = _jwt();
        bytes memory callData = abi.encodeWithSelector(escrow.claim.selector, kid, jwt, claims, RECIPIENT);
        uint256 calldataGas = _transactionCalldataGas(callData);

        VM.startPrank(RELAYER);
        VM.resumeGasMetering();
        uint256 startGas = gasleft();
        escrow.claim(kid, jwt, claims, RECIPIENT);
        uint256 executionGas = startGas - gasleft();
        VM.pauseGasMetering();
        VM.stopPrank();

        uint256 transactionGasUnits = 21_000 + calldataGas + executionGas;
        uint256 backendBufferedGasUnits = _backendBufferedGasLimit(transactionGasUnits);
        emit RelayGasEstimateMeasured(
            path,
            claims.length,
            transactionGasUnits,
            backendBufferedGasUnits,
            _ceilDiv(backendBufferedGasUnits, claims.length),
            callData.length
        );
    }

    function _transactionCalldataGas(bytes memory data) private pure returns (uint256 gasUnits) {
        for (uint256 index = 0; index < data.length; ++index) {
            gasUnits += data[index] == 0 ? 4 : 16;
        }
    }

    function _backendBufferedGasLimit(uint256 estimatedGas) private pure returns (uint256) {
        return (estimatedGas * 12) / 10 + 21_000;
    }

    function _ceilDiv(uint256 numerator, uint256 denominator) private pure returns (uint256) {
        return (numerator + denominator - 1) / denominator;
    }

    function _batchCellIds() private view returns (bytes[] memory) {
        return VM.parseJsonBytesArray(vectorJson, ".batchClaims.fiveCells.cellIds");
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

    function _bytesToBytes32(bytes memory data) private pure returns (bytes32 value) {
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

    function _signatureFor(EmailEscrow target, EmailEscrowTypes.KeyRegistryUpdate memory update)
        private
        returns (EmailEscrowTypes.SignerSignature memory signature)
    {
        (signature.v, signature.r, signature.s) = VM.sign(KEY_SIGNER_PRIVATE_KEY, target.hashKeyRegistryUpdate(update));
    }

    function _keySigner() private returns (address) {
        return VM.addr(KEY_SIGNER_PRIVATE_KEY);
    }

    function _storeKeySigner() private {
        VM.store(VECTOR_CONTRACT, bytes32(0), bytes32(uint256(uint160(_keySigner()))));
    }

    function _initialAudiences() private pure returns (bytes[] memory audiences) {
        audiences = new bytes[](1);
        audiences[0] = GOOGLE_AUDIENCE;
    }

    function _audiences(uint256 count) private pure returns (bytes[] memory audiences) {
        audiences = new bytes[](count);
        audiences[0] = GOOGLE_AUDIENCE;
        for (uint256 index = 1; index < count; ++index) {
            audiences[index] = abi.encodePacked("partner-", index, ".apps.googleusercontent.com");
        }
    }

    function _prefixedAudiences(uint256 count, string memory prefix) private pure returns (bytes[] memory audiences) {
        audiences = new bytes[](count);
        for (uint256 index = 0; index < count; ++index) {
            audiences[index] = abi.encodePacked(prefix, index, ".apps.googleusercontent.com");
        }
    }

    function _audienceHashes(bytes[] memory audiences) private pure returns (bytes32[] memory audienceHashes) {
        audienceHashes = new bytes32[](audiences.length);
        for (uint256 index = 0; index < audiences.length; ++index) {
            audienceHashes[index] = keccak256(audiences[index]);
        }
    }
}
