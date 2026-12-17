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
