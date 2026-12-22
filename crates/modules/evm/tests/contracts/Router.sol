// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

interface IRouterToken {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

interface IRouterPair {
    function token0() external view returns (address);
    function token1() external view returns (address);
    function getReserves() external view returns (uint112, uint112);
    function mint(address to) external returns (uint256);
    function swap(uint256 amount0Out, uint256 amount1Out, address to) external;
}

/// The router of one `Pair`: it pulls the caller's tokens into the pair with `transferFrom` (the
/// caller approves the router first) and calls the pair.
contract Router {
    IRouterPair public immutable pair;

    constructor(address pair_) {
        pair = IRouterPair(pair_);
    }

    /// The output of a swap of `amountIn` against these reserves: the Uniswap V2 formula, with
    /// the 0.3% fee taken from the input.
    function getAmountOut(uint256 amountIn, uint256 reserveIn, uint256 reserveOut)
        public
        pure
        returns (uint256)
    {
        require(amountIn > 0, "Router: insufficient input");
        require(reserveIn > 0 && reserveOut > 0, "Router: insufficient liquidity");
        uint256 amountInWithFee = amountIn * 997;
        return (amountInWithFee * reserveOut) / (reserveIn * 1000 + amountInWithFee);
    }

    function addLiquidity(
        address tokenA,
        address tokenB,
        uint256 amountA,
        uint256 amountB,
        address to
    ) external returns (uint256 liquidity) {
        require(_isPairOf(tokenA, tokenB), "Router: wrong tokens");
        require(IRouterToken(tokenA).transferFrom(msg.sender, address(pair), amountA), "Router: pull failed");
        require(IRouterToken(tokenB).transferFrom(msg.sender, address(pair), amountB), "Router: pull failed");
        return pair.mint(to);
    }

    /// Swaps exactly `amountIn` of `path[0]` for at least `amountOutMin` of `path[1]`.
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to
    ) external returns (uint256[] memory amounts) {
        require(path.length == 2 && _isPairOf(path[0], path[1]), "Router: invalid path");
        (uint112 reserve0, uint112 reserve1) = pair.getReserves();
        bool forward = path[0] == pair.token0();
        amounts = new uint256[](2);
        amounts[0] = amountIn;
        amounts[1] = forward
            ? getAmountOut(amountIn, reserve0, reserve1)
            : getAmountOut(amountIn, reserve1, reserve0);
        require(amounts[1] >= amountOutMin, "Router: insufficient output");
        require(IRouterToken(path[0]).transferFrom(msg.sender, address(pair), amountIn), "Router: pull failed");
        if (forward) {
            pair.swap(0, amounts[1], to);
        } else {
            pair.swap(amounts[1], 0, to);
        }
    }

    function _isPairOf(address a, address b) private view returns (bool) {
        address token0 = pair.token0();
        address token1 = pair.token1();
        return (a == token0 && b == token1) || (a == token1 && b == token0);
    }
}
