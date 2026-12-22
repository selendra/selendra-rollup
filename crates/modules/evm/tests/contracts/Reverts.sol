// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

/// One way to fail per function.
contract Reverts {
    error Custom(uint256 code, address caller);

    uint256 public stored;

    /// `Error(string)`.
    function reason() external pure {
        revert("Reverts: a reason");
    }

    /// A custom error with arguments.
    function custom(uint256 code) external view {
        revert Custom(code, msg.sender);
    }

    /// `Panic(0x12)` when `b` is zero.
    function divide(uint256 a, uint256 b) external pure returns (uint256) {
        return a / b;
    }

    /// `Panic(0x01)` when `ok` is false.
    function check(bool ok) external pure {
        assert(ok);
    }

    /// Writes storage, then reverts: the write is undone.
    function writeThenRevert(uint256 value) external {
        stored = value;
        revert("Reverts: undone");
    }

    /// Runs out of gas.
    function burn() external pure {
        while (true) {}
    }

    /// Calls `burn` on itself with `gasLimit` and records whether it finished: the inner call runs
    /// out of gas, this one does not.
    function tryBurn(uint256 gasLimit) external returns (bool ok) {
        (ok,) = address(this).call{gas: gasLimit}(abi.encodeCall(this.burn, ()));
        stored = ok ? 1 : 2;
    }
}
