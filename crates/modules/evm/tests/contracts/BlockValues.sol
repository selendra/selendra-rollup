// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.39;

/// Stores what the environment shows a transaction, one value per storage slot, in this order
/// (slots 0 to 8), and returns them.
contract BlockValues {
    bytes32 public previousBlockHash;
    uint256 public baseFee;
    uint256 public chainId;
    uint256 public timestamp;
    uint256 public gasPrice;
    uint256 public number;
    address public coinbase;
    uint256 public gasLimit;
    uint256 public prevrandao;

    function record()
        external
        returns (bytes32, uint256, uint256, uint256, uint256, uint256, address, uint256, uint256)
    {
        previousBlockHash = blockhash(block.number - 1);
        baseFee = block.basefee;
        chainId = block.chainid;
        timestamp = block.timestamp;
        gasPrice = tx.gasprice;
        number = block.number;
        coinbase = block.coinbase;
        gasLimit = block.gaslimit;
        prevrandao = block.prevrandao;
        return (previousBlockHash, baseFee, chainId, timestamp, gasPrice, number, coinbase, gasLimit, prevrandao);
    }
}
