// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

contract DemoToken {
    uint256 public totalSupply;

    mapping(address account => uint256 balance) public balanceOf;
    mapping(address owner => mapping(address spender => uint256 amount)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 amount);
    event Approval(address indexed owner, address indexed spender, uint256 amount);

    constructor(address initialRecipient, uint256 initialSupply) {
        _mint(initialRecipient, initialSupply);
    }

    function name() external pure returns (string memory) {
        return "zkFold Demo Token";
    }

    function symbol() external pure returns (string memory) {
        return "ZKFD";
    }

    function decimals() external pure returns (uint8) {
        return 18;
    }

    function mint(address recipient, uint256 amount) external returns (bool) {
        _mint(recipient, amount);
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address recipient, uint256 amount) external returns (bool) {
        _transfer(msg.sender, recipient, amount);
        return true;
    }

    function transferFrom(address owner, address recipient, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[owner][msg.sender];
        require(allowed >= amount, "allowance");

        if (allowed != type(uint256).max) {
            allowance[owner][msg.sender] = allowed - amount;
        }

        _transfer(owner, recipient, amount);
        return true;
    }

    function _mint(address recipient, uint256 amount) private {
        require(recipient != address(0), "recipient");

        totalSupply += amount;
        balanceOf[recipient] += amount;
        emit Transfer(address(0), recipient, amount);
    }

    function _transfer(address owner, address recipient, uint256 amount) private {
        require(recipient != address(0), "recipient");
        require(balanceOf[owner] >= amount, "balance");

        balanceOf[owner] -= amount;
        balanceOf[recipient] += amount;
        emit Transfer(owner, recipient, amount);
    }
}
