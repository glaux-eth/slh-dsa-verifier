// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// Preserve the original example imports. New integrations can import the adapter directly from src/.
import {Erc7913SlhVerifier, IERC7913SignatureVerifier} from "../src/Erc7913SlhVerifier.sol";
import {ISlhDsaVerifier} from "../src/ISlhDsaVerifier.sol";
import {UnexpectedVerifierCodehash, requireLockedVerifier} from "./VerifierCodehash.sol";
