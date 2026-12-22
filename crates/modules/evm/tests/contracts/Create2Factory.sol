// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

/// Deploys contracts with `CREATE2`.
contract Create2Factory {
    event Deployed(address indexed deployed, bytes32 indexed salt);

    /// Creates a contract from `initCode` at the address `addressOf(salt, keccak256(initCode))`,
    /// endowed with the value of the call. A creation that fails (the address is taken, or the
    /// init code reverts) returns the zero address and logs nothing.
    function deploy(bytes32 salt, bytes memory initCode) external payable returns (address deployed) {
        assembly {
            deployed := create2(callvalue(), add(initCode, 0x20), mload(initCode), salt)
        }
        if (deployed != address(0)) {
            emit Deployed(deployed, salt);
        }
    }

    /// The address `deploy(salt, initCode)` creates for `initCodeHash = keccak256(initCode)`.
    function addressOf(bytes32 salt, bytes32 initCodeHash) external view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initCodeHash)))));
    }
}
