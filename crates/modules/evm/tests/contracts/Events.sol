// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

/// Logs with no topic to four, data only, and indexed fields only.
contract Events {
    event Anonymous0() anonymous;
    event One(uint256 value);
    event Two(uint256 indexed a, uint256 value);
    event Three(uint256 indexed a, uint256 indexed b, uint256 value);
    event Four(uint256 indexed a, uint256 indexed b, uint256 indexed c, uint256 value);
    event Anonymous4(uint256 indexed a, uint256 indexed b, uint256 indexed c, uint256 indexed d) anonymous;
    event DataOnly(uint256 a, bytes b, string c);
    event IndexedOnly(uint256 indexed a, address indexed b);

    function anonymous0() external {
        emit Anonymous0();
    }

    function one(uint256 value) external {
        emit One(value);
    }

    function two(uint256 a, uint256 value) external {
        emit Two(a, value);
    }

    function three(uint256 a, uint256 b, uint256 value) external {
        emit Three(a, b, value);
    }

    function four(uint256 a, uint256 b, uint256 c, uint256 value) external {
        emit Four(a, b, c, value);
    }

    function anonymous4(uint256 a, uint256 b, uint256 c, uint256 d) external {
        emit Anonymous4(a, b, c, d);
    }

    function dataOnly(uint256 a, bytes calldata b, string calldata c) external {
        emit DataOnly(a, b, c);
    }

    function indexedOnly(uint256 a, address b) external {
        emit IndexedOnly(a, b);
    }
}
