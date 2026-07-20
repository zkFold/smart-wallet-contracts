// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {EmailEscrow} from "../src/EmailEscrow.sol";
import {
    CellDoesNotExist,
    InvalidGoogleAudienceCount,
    InvalidNativeAmount,
    InvalidRelayFeeTopUp,
    InvalidSigner,
    InvalidToken,
    InvalidTokenAmount,
    InvalidTokenBalanceDelta,
    RefundNotAvailable,
    RelayFeeTopUpClosed
} from "../src/errors/EmailEscrowErrors.sol";
import {EmailEscrowTypes} from "../src/types/EmailEscrowTypes.sol";

interface Vm {
    function deal(address account, uint256 newBalance) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function prank(address account) external;
    function startPrank(address account) external;
    function stopPrank() external;
    function warp(uint256 newTimestamp) external;
}

contract MockERC20 {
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

    function transferFrom(address from, address to, uint256 amount) public virtual returns (bool) {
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

contract FeeOnTransferERC20 is MockERC20 {
    uint256 private constant FEE_BPS = 1_000;
    uint256 private constant BPS_DENOMINATOR = 10_000;

    function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "allowance");

        if (allowed != type(uint256).max) {
            allowance[from][msg.sender] = allowed - amount;
        }

        uint256 fee = amount * FEE_BPS / BPS_DENOMINATOR;
        uint256 received = amount - fee;

        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += received;

        emit Transfer(from, to, received);
        emit Transfer(from, address(0), fee);

        return true;
    }
}

contract OutgoingFeeERC20 is MockERC20 {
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

contract EmailEscrowTest {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant RELAY_FEE = 0.01 ether;
    uint256 private constant RELAY_FEE_TOP_UP = 0.02 ether;
    uint256 private constant NATIVE_AMOUNT = 1 ether;
    uint256 private constant TOKEN_AMOUNT = 500 ether;

    address private constant KEY_UPDATE_SIGNER = address(0x51A7E);
    address private constant SENDER = address(0xA11CE);
    address private constant REFUNDER = address(0xB0B);
    address private constant TOP_UPPER = address(0xCAFE);
    bytes32 private constant EMAIL_HASH = keccak256("user@gmail.com");
    bytes private constant GOOGLE_AUDIENCE = "371998750978-e37jv74nidepreqdn9p55j5ve7nv7pi0.apps.googleusercontent.com";

    EmailEscrow private escrow;
    MockERC20 private token;

    event CellCreated(
        bytes32 indexed cellId,
        bytes32 indexed emailHash,
        address indexed sender,
        uint256 nonce,
        address token,
        uint256 amount,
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

    function setUp() public {
        escrow = new EmailEscrow(KEY_UPDATE_SIGNER, _initialAudiences());
        token = new MockERC20();

        VM.deal(SENDER, 10 ether);
        VM.deal(REFUNDER, 1 ether);
        VM.deal(TOP_UPPER, 1 ether);
        token.mint(SENDER, 10_000 ether);
    }

    function testVersionIsAvailable() public view {
        assert(bytes(escrow.version()).length > 0);
    }

    function testConfigAccessors() public view {
        assert(escrow.googleKeyUpdateSigner() == KEY_UPDATE_SIGNER);
        assert(escrow.refundTimeout() == 7 days);
        assert(escrow.googleAudienceCount() == 1);
        assert(escrow.isGoogleAudience(GOOGLE_AUDIENCE));
    }

    function testConstructorRejectsZeroKeyUpdateSigner() public {
        VM.expectRevert(abi.encodeWithSelector(InvalidSigner.selector, address(0)));

        new EmailEscrow(address(0), _initialAudiences());
    }

    function testConstructorRejectsEmptyAudienceList() public {
        bytes[] memory audiences = new bytes[](0);

        VM.expectRevert(abi.encodeWithSelector(InvalidGoogleAudienceCount.selector, 0));

        new EmailEscrow(KEY_UPDATE_SIGNER, audiences);
    }

    function testConstructorAcceptsDuplicateAudience() public {
        bytes[] memory audiences = new bytes[](2);
        audiences[0] = GOOGLE_AUDIENCE;
        audiences[1] = GOOGLE_AUDIENCE;

        EmailEscrow duplicateEscrow = new EmailEscrow(KEY_UPDATE_SIGNER, audiences);

        assert(duplicateEscrow.googleAudienceCount() == 2);
        assert(duplicateEscrow.isGoogleAudience(GOOGLE_AUDIENCE));
    }

    function testMissingCellDoesNotExist() public view {
        (bool exists, EmailEscrowTypes.Cell memory cell) = escrow.getCell(keccak256("missing"));

        assert(!exists);
        assert(cell.amount == 0);
    }

    function testSendNativeCreatesCell() public {
        bytes32 expectedCellId = escrow.computeCellId(EMAIL_HASH, 0);

        VM.expectEmit(true, true, true, true, address(escrow));
        emit CellCreated(expectedCellId, EMAIL_HASH, SENDER, 0, address(0), NATIVE_AMOUNT, RELAY_FEE);

        VM.prank(SENDER);
        bytes32 cellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);

        assert(cellId == expectedCellId);
        assert(escrow.perEmailCounter(EMAIL_HASH) == 1);
        assert(address(escrow).balance == NATIVE_AMOUNT + RELAY_FEE);

        (bool exists, EmailEscrowTypes.Cell memory cell) = escrow.getCell(cellId);
        assert(exists);
        assert(cell.emailHash == EMAIL_HASH);
        assert(cell.sender == SENDER);
        assert(cell.token == address(0));
        assert(cell.amount == NATIVE_AMOUNT);
        assert(cell.relayFee == RELAY_FEE);
        assert(cell.nonce == 0);
        assert(cell.createdAt == block.timestamp);
    }

    function testSendNativeUsesPerEmailCounter() public {
        VM.startPrank(SENDER);
        bytes32 firstCellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);
        bytes32 secondCellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);
        VM.stopPrank();

        assert(firstCellId == escrow.computeCellId(EMAIL_HASH, 0));
        assert(secondCellId == escrow.computeCellId(EMAIL_HASH, 1));
        assert(escrow.perEmailCounter(EMAIL_HASH) == 2);

        (bool firstExists, EmailEscrowTypes.Cell memory firstCell) = escrow.getCell(firstCellId);
        (bool secondExists, EmailEscrowTypes.Cell memory secondCell) = escrow.getCell(secondCellId);

        assert(firstExists);
        assert(secondExists);
        assert(firstCell.nonce == 0);
        assert(secondCell.nonce == 1);
    }

    function testSendNativeRejectsRelayFeeOnlyPayment() public {
        VM.expectRevert(InvalidNativeAmount.selector);

        VM.prank(SENDER);
        escrow.sendNative{value: RELAY_FEE}(EMAIL_HASH, RELAY_FEE);
    }

    function testSendERC20CreatesCell() public {
        bytes32 expectedCellId = escrow.computeCellId(EMAIL_HASH, 0);

        VM.startPrank(SENDER);
        token.approve(address(escrow), TOKEN_AMOUNT);

        VM.expectEmit(true, true, true, true, address(escrow));
        emit CellCreated(expectedCellId, EMAIL_HASH, SENDER, 0, address(token), TOKEN_AMOUNT, RELAY_FEE);

        bytes32 cellId = escrow.sendERC20{value: RELAY_FEE}(EMAIL_HASH, address(token), TOKEN_AMOUNT);
        VM.stopPrank();

        assert(cellId == expectedCellId);
        assert(token.balanceOf(address(escrow)) == TOKEN_AMOUNT);
        assert(address(escrow).balance == RELAY_FEE);

        (bool exists, EmailEscrowTypes.Cell memory cell) = escrow.getCell(cellId);
        assert(exists);
        assert(cell.emailHash == EMAIL_HASH);
        assert(cell.sender == SENDER);
        assert(cell.token == address(token));
        assert(cell.amount == TOKEN_AMOUNT);
        assert(cell.relayFee == RELAY_FEE);
        assert(cell.nonce == 0);
        assert(cell.createdAt == block.timestamp);
    }

    function testSendERC20RejectsNativeTokenSentinel() public {
        VM.expectRevert(InvalidToken.selector);

        VM.prank(SENDER);
        escrow.sendERC20{value: RELAY_FEE}(EMAIL_HASH, address(0), TOKEN_AMOUNT);
    }

    function testSendERC20RejectsZeroAmount() public {
        VM.expectRevert(InvalidTokenAmount.selector);

        VM.prank(SENDER);
        escrow.sendERC20{value: RELAY_FEE}(EMAIL_HASH, address(token), 0);
    }

    function testSendERC20RejectsFeeOnTransferToken() public {
        FeeOnTransferERC20 feeToken = new FeeOnTransferERC20();
        feeToken.mint(SENDER, TOKEN_AMOUNT);

        uint256 expectedReceived = TOKEN_AMOUNT * 9_000 / 10_000;
        bytes memory expectedRevert =
            abi.encodeWithSelector(InvalidTokenBalanceDelta.selector, TOKEN_AMOUNT, expectedReceived);

        VM.startPrank(SENDER);
        feeToken.approve(address(escrow), TOKEN_AMOUNT);
        VM.expectRevert(expectedRevert);
        escrow.sendERC20{value: RELAY_FEE}(EMAIL_HASH, address(feeToken), TOKEN_AMOUNT);
        VM.stopPrank();
    }

    function testTopUpRelayFeeIncreasesCellBudget() public {
        VM.prank(SENDER);
        bytes32 cellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);

        VM.expectEmit(true, true, true, true, address(escrow));
        emit RelayFeeToppedUp(cellId, EMAIL_HASH, TOP_UPPER, RELAY_FEE_TOP_UP, RELAY_FEE + RELAY_FEE_TOP_UP);

        VM.prank(TOP_UPPER);
        uint256 relayFee = escrow.topUpRelayFee{value: RELAY_FEE_TOP_UP}(cellId);

        assert(relayFee == RELAY_FEE + RELAY_FEE_TOP_UP);
        assert(address(escrow).balance == NATIVE_AMOUNT + RELAY_FEE + RELAY_FEE_TOP_UP);

        (bool exists, EmailEscrowTypes.Cell memory cell) = escrow.getCell(cellId);
        assert(exists);
        assert(cell.relayFee == RELAY_FEE + RELAY_FEE_TOP_UP);
    }

    function testTopUpRelayFeeRejectsZeroValue() public {
        VM.prank(SENDER);
        bytes32 cellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);

        VM.expectRevert(InvalidRelayFeeTopUp.selector);

        VM.prank(TOP_UPPER);
        escrow.topUpRelayFee(cellId);
    }

    function testTopUpRelayFeeRejectsMissingCell() public {
        bytes32 cellId = escrow.computeCellId(EMAIL_HASH, 0);

        VM.expectRevert(abi.encodeWithSelector(CellDoesNotExist.selector, cellId));

        VM.prank(TOP_UPPER);
        escrow.topUpRelayFee{value: RELAY_FEE_TOP_UP}(cellId);
    }

    function testTopUpRelayFeeRejectsAfterRefundTimeout() public {
        VM.prank(SENDER);
        bytes32 cellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);

        (bool exists, EmailEscrowTypes.Cell memory cell) = escrow.getCell(cellId);
        assert(exists);
        uint256 availableAt = cell.createdAt + escrow.refundTimeout();
        VM.warp(availableAt);

        VM.expectRevert(abi.encodeWithSelector(RelayFeeTopUpClosed.selector, availableAt, block.timestamp));

        VM.prank(TOP_UPPER);
        escrow.topUpRelayFee{value: RELAY_FEE_TOP_UP}(cellId);
    }

    function testRefundNativeAfterTopUpReturnsFullRelayFeeBudget() public {
        VM.prank(SENDER);
        bytes32 cellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);

        VM.prank(TOP_UPPER);
        escrow.topUpRelayFee{value: RELAY_FEE_TOP_UP}(cellId);

        VM.warp(block.timestamp + escrow.refundTimeout());

        uint256 senderBalanceBefore = SENDER.balance;

        VM.expectEmit(true, true, true, true, address(escrow));
        emit CellRefunded(cellId, EMAIL_HASH, SENDER, address(0), NATIVE_AMOUNT, RELAY_FEE + RELAY_FEE_TOP_UP);

        VM.prank(REFUNDER);
        escrow.refund(cellId);

        assert(SENDER.balance == senderBalanceBefore + NATIVE_AMOUNT + RELAY_FEE + RELAY_FEE_TOP_UP);
        assert(address(escrow).balance == 0);
    }

    function testRefundNativeAfterTimeout() public {
        VM.prank(SENDER);
        bytes32 cellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);

        VM.warp(block.timestamp + escrow.refundTimeout());

        VM.expectEmit(true, true, true, true, address(escrow));
        emit CellRefunded(cellId, EMAIL_HASH, SENDER, address(0), NATIVE_AMOUNT, RELAY_FEE);

        VM.prank(REFUNDER);
        bytes32 refundedCellId = escrow.refund(cellId);

        assert(refundedCellId == cellId);
        assert(address(escrow).balance == 0);
        (bool exists,) = escrow.getCell(cellId);
        assert(!exists);
    }

    function testRefundERC20AfterTimeout() public {
        VM.startPrank(SENDER);
        token.approve(address(escrow), TOKEN_AMOUNT);
        bytes32 cellId = escrow.sendERC20{value: RELAY_FEE}(EMAIL_HASH, address(token), TOKEN_AMOUNT);
        VM.stopPrank();

        VM.warp(block.timestamp + escrow.refundTimeout());

        VM.prank(REFUNDER);
        escrow.refund(cellId);

        assert(token.balanceOf(SENDER) == 10_000 ether);
        assert(address(escrow).balance == 0);
        (bool exists,) = escrow.getCell(cellId);
        assert(!exists);
    }

    function testRefundERC20WithOutgoingFeeDeletesCell() public {
        OutgoingFeeERC20 feeToken = new OutgoingFeeERC20();
        feeToken.mint(SENDER, TOKEN_AMOUNT);
        uint256 expectedReceived = TOKEN_AMOUNT * 9_000 / 10_000;

        VM.startPrank(SENDER);
        feeToken.approve(address(escrow), TOKEN_AMOUNT);
        bytes32 cellId = escrow.sendERC20{value: RELAY_FEE}(EMAIL_HASH, address(feeToken), TOKEN_AMOUNT);
        VM.stopPrank();

        VM.warp(block.timestamp + escrow.refundTimeout());

        VM.prank(REFUNDER);
        escrow.refund(cellId);

        assert(feeToken.balanceOf(SENDER) == expectedReceived);
        assert(feeToken.balanceOf(address(escrow)) == 0);
        (bool exists,) = escrow.getCell(cellId);
        assert(!exists);
    }

    function testRefundRejectsBeforeTimeout() public {
        VM.prank(SENDER);
        bytes32 cellId = escrow.sendNative{value: NATIVE_AMOUNT + RELAY_FEE}(EMAIL_HASH, RELAY_FEE);

        (bool exists, EmailEscrowTypes.Cell memory cell) = escrow.getCell(cellId);
        assert(exists);
        uint256 availableAt = cell.createdAt + escrow.refundTimeout();
        bytes memory expectedRevert = abi.encodeWithSelector(RefundNotAvailable.selector, availableAt, block.timestamp);

        VM.expectRevert(expectedRevert);

        escrow.refund(cellId);
    }

    function _initialAudiences() private pure returns (bytes[] memory audiences) {
        audiences = new bytes[](1);
        audiences[0] = GOOGLE_AUDIENCE;
    }
}
