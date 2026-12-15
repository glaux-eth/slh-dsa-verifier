// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

error UnexpectedVerifierCodehash();

function requireLockedVerifier(address verifier) view {
    // GlauxSlhVerifier v0.1.0 runtime Keccak-256 from parity.lock.json.
    bytes32 expectedCodehash = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;
    if (verifier.codehash != expectedCodehash) revert UnexpectedVerifierCodehash();
}
