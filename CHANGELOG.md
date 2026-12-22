# Changelog

Notable changes to the Solidity sources and the `@glaux-eth/slh-dsa-verifier` npm package. Both use the same version number.

**Every release listed here is unaudited. Testnets and local tests only.** [Security policy](SECURITY.md)

## [0.2.0] - 2026-12-22

This release adds an optional ERC-7913 adapter and matching JavaScript and TypeScript helpers. `src/GlauxSlhVerifier.sol` is unchanged from `v0.1.0`, with the same 2,058 B runtime and code hash. The adapter, its codehash helper and the npm package are outside the [focused audit scope](AUDIT_SCOPE.md).

### Added

- [`src/Erc7913SlhVerifier.sol`](src/Erc7913SlhVerifier.sol), an optional, separately deployed ERC-7913 adapter that calls the pinned verifier. Existing imports from `examples/Erc7913SlhVerifier.sol` still work through a re-export. ([#20])
- [`test/Erc7913MultiSignerCompat.t.sol`](test/Erc7913MultiSignerCompat.t.sol), which tests the adapter against a test-only model of OpenZeppelin `MultiSignerERC7913`. It covers a single SLH-DSA signer, a 2-of-3 set with two ECDSA accounts, and rejection of malformed, duplicate and unregistered signers. ([#20])
- npm: `ERC7913_SLH_VERIFIER_ABI`, `ERC7913_VERIFY_SELECTOR`, `ERC7913_MAGIC_VALUE` and `ERC7913_INVALID_VALUE`, with TypeScript declarations. ([#21])
- npm: `encodeErc7913VerifyCalldata` and `decodeErc7913VerifyReturn` for calling the adapter through `eth_call`. ([#21])
- npm: `encodeErc7913Signer`, which packs the adapter address and public key into the 52-byte signer that ERC-7913 accounts register. ([#21])
- [Integration guide](docs/INTEGRATION_GUIDE.md) for direct Solidity calls, the ERC-7913 adapter and the npm package. ([#19])

### Changed

- The parity lock and the npm `TESTNET_CANDIDATE_CHAIN_IDS` export agree on all four Sepolia testnets: Ethereum, Arbitrum, Base and OP Sepolia. All four deployments remain testnet candidates (`canonical: false`). ([#20])
- Expanded the [Capability Fragments guide](docs/CAPABILITY_FRAGMENTS.md) showcase of this experimental, testnet-only research. ([#19])

[0.2.0]: https://github.com/glaux-eth/slh-dsa-verifier/compare/v0.1.0...v0.2.0
[#19]: https://github.com/glaux-eth/slh-dsa-verifier/pull/19
[#20]: https://github.com/glaux-eth/slh-dsa-verifier/pull/20
[#21]: https://github.com/glaux-eth/slh-dsa-verifier/pull/21
