//! The Solidity fixtures (Phase 7 S10b): the artifacts `scripts/build-evm-contracts.sh` built with
//! solc 0.8.39 (checked in under `tests/contracts/out/`, read with `include_str!`: no test needs
//! the compiler), and the ABI of each contract, declared with `sol!` from the sources' signatures.
#![allow(dead_code)]

use alloy_primitives::hex;
use alloy_sol_types::sol;

/// The creation code of a contract: init code, to which the encoded constructor arguments are
/// appended.
pub fn creation(artifact: &str) -> Vec<u8> {
    hex::decode(artifact.trim()).expect("an artifact is hex")
}

/// The creation code of `artifact` followed by `arguments`.
pub fn creation_with(artifact: &str, arguments: &[u8]) -> Vec<u8> {
    let mut code = creation(artifact);
    code.extend_from_slice(arguments);
    code
}

macro_rules! artifacts {
    ($($name:ident => $file:literal),* $(,)?) => {
        $(
            pub const $name: &str =
                include_str!(concat!("../contracts/out/", $file));
        )*
    };
}

// Creation code (`.bin`) and the code of the deployed contract (`.bin-runtime`).
artifacts! {
    TOKEN => "Token.bin",
    PAIR => "Pair.bin",
    ROUTER => "Router.bin",
    CREATE2_FACTORY => "Create2Factory.bin",
    CREATE2_FACTORY_RUNTIME => "Create2Factory.bin-runtime",
    REVERTS => "Reverts.bin",
    REVERTS_RUNTIME => "Reverts.bin-runtime",
    EVENTS => "Events.bin",
    EVENTS_RUNTIME => "Events.bin-runtime",
    BLOCK_VALUES => "BlockValues.bin",
    BLOCK_VALUES_RUNTIME => "BlockValues.bin-runtime",
}

sol! {
    contract Token {
        constructor(string name_, string symbol_, uint256 supply);
        function name() view returns (string);
        function symbol() view returns (string);
        function decimals() view returns (uint8);
        function totalSupply() view returns (uint256);
        function owner() view returns (address);
        function balanceOf(address account) view returns (uint256);
        function allowance(address owner, address spender) view returns (uint256);
        function mint(address to, uint256 amount);
        function transfer(address to, uint256 amount) returns (bool);
        function approve(address spender, uint256 amount) returns (bool);
        function transferFrom(address from, address to, uint256 amount) returns (bool);
        event Transfer(address indexed from, address indexed to, uint256 value);
        event Approval(address indexed owner, address indexed spender, uint256 value);
    }

    contract Pair {
        constructor(address tokenA, address tokenB);
        function token0() view returns (address);
        function token1() view returns (address);
        function getReserves() view returns (uint112, uint112);
        function totalSupply() view returns (uint256);
        function balanceOf(address account) view returns (uint256);
        function mint(address to) returns (uint256 liquidity);
        function swap(uint256 amount0Out, uint256 amount1Out, address to);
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
    }

    contract Router {
        constructor(address pair_);
        function pair() view returns (address);
        function getAmountOut(uint256 amountIn, uint256 reserveIn, uint256 reserveOut)
            pure
            returns (uint256);
        function addLiquidity(
            address tokenA,
            address tokenB,
            uint256 amountA,
            uint256 amountB,
            address to
        ) returns (uint256 liquidity);
        function swapExactTokensForTokens(
            uint256 amountIn,
            uint256 amountOutMin,
            address[] path,
            address to
        ) returns (uint256[] amounts);
    }

    contract Create2Factory {
        function deploy(bytes32 salt, bytes initCode) payable returns (address deployed);
        function addressOf(bytes32 salt, bytes32 initCodeHash) view returns (address);
        event Deployed(address indexed deployed, bytes32 indexed salt);
    }

    contract Reverts {
        error Custom(uint256 code, address caller);
        function stored() view returns (uint256);
        function reason() pure;
        function custom(uint256 code) view;
        function divide(uint256 a, uint256 b) pure returns (uint256);
        function check(bool ok) pure;
        function writeThenRevert(uint256 value);
        function burn() pure;
        function tryBurn(uint256 gasLimit) returns (bool ok);
    }

    contract Events {
        event Anonymous0() anonymous;
        event One(uint256 value);
        event Two(uint256 indexed a, uint256 value);
        event Three(uint256 indexed a, uint256 indexed b, uint256 value);
        event Four(uint256 indexed a, uint256 indexed b, uint256 indexed c, uint256 value);
        event Anonymous4(
            uint256 indexed a,
            uint256 indexed b,
            uint256 indexed c,
            uint256 indexed d
        ) anonymous;
        event DataOnly(uint256 a, bytes b, string c);
        event IndexedOnly(uint256 indexed a, address indexed b);
        function anonymous0();
        function one(uint256 value);
        function two(uint256 a, uint256 value);
        function three(uint256 a, uint256 b, uint256 value);
        function four(uint256 a, uint256 b, uint256 c, uint256 value);
        function anonymous4(uint256 a, uint256 b, uint256 c, uint256 d);
        function dataOnly(uint256 a, bytes b, string c);
        function indexedOnly(uint256 a, address b);
    }

    contract BlockValues {
        function record()
            returns (bytes32, uint256, uint256, uint256, uint256, uint256, address, uint256, uint256);
    }
}
