// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

interface IPairToken {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// A constant-product pair of two tokens, with the Uniswap V2 constant-product rule and its 0.3%
/// fee. Liquidity is added by sending both tokens to the pair, then calling `mint`; a swap sends
/// the input to the pair, then calls `swap` for the output. The reserves are `uint112`, and a
/// balance that does not fit reverts (no truncating cast).
contract Pair {
    uint256 public constant MINIMUM_LIQUIDITY = 1000;

    address public immutable token0;
    address public immutable token1;

    uint112 private reserve0;
    uint112 private reserve1;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    event Mint(address indexed sender, uint256 amount0, uint256 amount1);
    event Swap(
        address indexed sender,
        uint256 amount0In,
        uint256 amount1In,
        uint256 amount0Out,
        uint256 amount1Out,
        address indexed to
    );
    event Sync(uint112 reserve0, uint112 reserve1);

    constructor(address tokenA, address tokenB) {
        require(tokenA != tokenB, "Pair: identical tokens");
        (token0, token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
    }

    function getReserves() external view returns (uint112, uint112) {
        return (reserve0, reserve1);
    }

    /// Credits liquidity for the tokens sent to the pair since the last update.
    function mint(address to) external returns (uint256 liquidity) {
        uint256 balance0 = IPairToken(token0).balanceOf(address(this));
        uint256 balance1 = IPairToken(token1).balanceOf(address(this));
        uint256 amount0 = balance0 - reserve0;
        uint256 amount1 = balance1 - reserve1;
        if (totalSupply == 0) {
            liquidity = _sqrt(amount0 * amount1);
            require(liquidity > MINIMUM_LIQUIDITY, "Pair: insufficient liquidity");
            liquidity -= MINIMUM_LIQUIDITY;
            totalSupply = MINIMUM_LIQUIDITY;
            balanceOf[address(0)] = MINIMUM_LIQUIDITY;
        } else {
            uint256 a = (amount0 * totalSupply) / reserve0;
            uint256 b = (amount1 * totalSupply) / reserve1;
            liquidity = a < b ? a : b;
            require(liquidity > 0, "Pair: insufficient liquidity");
        }
        totalSupply += liquidity;
        balanceOf[to] += liquidity;
        _update(balance0, balance1);
        emit Mint(msg.sender, amount0, amount1);
    }

    /// Sends the outputs to `to`, and checks the constant product after the 0.3% fee on the
    /// inputs sent to the pair since the last update.
    function swap(uint256 amount0Out, uint256 amount1Out, address to) external {
        require(amount0Out > 0 || amount1Out > 0, "Pair: insufficient output");
        require(amount0Out < reserve0 && amount1Out < reserve1, "Pair: insufficient liquidity");
        require(to != token0 && to != token1, "Pair: invalid recipient");
        if (amount0Out > 0) require(IPairToken(token0).transfer(to, amount0Out), "Pair: transfer failed");
        if (amount1Out > 0) require(IPairToken(token1).transfer(to, amount1Out), "Pair: transfer failed");
        uint256 balance0 = IPairToken(token0).balanceOf(address(this));
        uint256 balance1 = IPairToken(token1).balanceOf(address(this));
        uint256 amount0In = balance0 > reserve0 - amount0Out ? balance0 - (reserve0 - amount0Out) : 0;
        uint256 amount1In = balance1 > reserve1 - amount1Out ? balance1 - (reserve1 - amount1Out) : 0;
        require(amount0In > 0 || amount1In > 0, "Pair: insufficient input");
        uint256 adjusted0 = balance0 * 1000 - amount0In * 3;
        uint256 adjusted1 = balance1 * 1000 - amount1In * 3;
        require(
            adjusted0 * adjusted1 >= uint256(reserve0) * uint256(reserve1) * 1000 ** 2,
            "Pair: constant product"
        );
        _update(balance0, balance1);
        emit Swap(msg.sender, amount0In, amount1In, amount0Out, amount1Out, to);
    }

    function _update(uint256 balance0, uint256 balance1) private {
        require(balance0 <= type(uint112).max && balance1 <= type(uint112).max, "Pair: overflow");
        reserve0 = uint112(balance0);
        reserve1 = uint112(balance1);
        emit Sync(reserve0, reserve1);
    }

    function _sqrt(uint256 y) private pure returns (uint256 z) {
        if (y > 3) {
            z = y;
            uint256 x = y / 2 + 1;
            while (x < z) {
                z = x;
                x = (y / x + x) / 2;
            }
        } else if (y != 0) {
            z = 1;
        }
    }
}
