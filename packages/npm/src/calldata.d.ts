export type Hex = `0x${string}`;
export type BytesLike = string | Uint8Array;

export declare const GLAUX_SLH_VERIFIER_SELECTOR: "0x3187b2d4";

export declare const SLH_DSA_SHA2_128S_PARAMS: {
  readonly pkBytes: 32;
  readonly sigBytes: 7856;
  readonly maxContextBytes: 255;
};

/** Encodes a verifier call using the raw message and its signing context. */
export declare function encodeVerifyPureCalldata(
  publicKey: BytesLike,
  context: BytesLike,
  message: BytesLike,
  signature: BytesLike,
): Hex;

/** Encodes a verifier call for a 32-byte message signed with empty context. */
export declare function encodeVerifyMessage32Calldata(
  publicKey: BytesLike,
  message32: BytesLike,
  signature: BytesLike,
): Hex;

/** Decodes exactly one canonical ABI bool word. */
export declare function decodeVerifyPureReturn(returnData: BytesLike): boolean;

export declare const ERC7913_VERIFY_SELECTOR: "0x024ad318";
export declare const ERC7913_MAGIC_VALUE: "0x024ad318";
export declare const ERC7913_INVALID_VALUE: "0xffffffff";

export declare const ERC7913_SLH_VERIFIER_ABI: readonly [
  {
    readonly type: "function";
    readonly name: "verify";
    readonly inputs: readonly [
      { readonly name: "key"; readonly type: "bytes"; readonly internalType: "bytes" },
      { readonly name: "hash"; readonly type: "bytes32"; readonly internalType: "bytes32" },
      { readonly name: "signature"; readonly type: "bytes"; readonly internalType: "bytes" },
    ];
    readonly outputs: readonly [{
      readonly name: "";
      readonly type: "bytes4";
      readonly internalType: "bytes4";
    }];
    readonly stateMutability: "view";
  },
  {
    readonly type: "function";
    readonly name: "supportsInterface";
    readonly inputs: readonly [
      { readonly name: "interfaceId"; readonly type: "bytes4"; readonly internalType: "bytes4" },
    ];
    readonly outputs: readonly [{
      readonly name: "";
      readonly type: "bool";
      readonly internalType: "bool";
    }];
    readonly stateMutability: "pure";
  },
];

/** Encodes an `Erc7913SlhVerifier.verify` call for a 32-byte key and hash and a 7,856-byte signature. */
export declare function encodeErc7913VerifyCalldata(args: {
  readonly key: BytesLike;
  readonly hash: BytesLike;
  readonly signature: BytesLike;
}): Hex;

/**
 * Decodes exactly one ABI bytes4 word: `true` for the magic value, `false` for `0xffffffff`.
 * Throws for any other data.
 */
export declare function decodeErc7913VerifyReturn(data: BytesLike): boolean;

/**
 * Packs the 52-byte ERC-7913 signer `verifierAddress || pk`.
 * The address must be an ERC-7913 adapter deployment, not the underlying `verifyPure` contract.
 * Mixed-case addresses are accepted without an EIP-55 checksum check.
 */
export declare function encodeErc7913Signer(verifierAddress: BytesLike, pk: BytesLike): Hex;
