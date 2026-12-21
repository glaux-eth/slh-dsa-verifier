export {
  ERC7913_INVALID_VALUE,
  ERC7913_MAGIC_VALUE,
  ERC7913_SLH_VERIFIER_ABI,
  ERC7913_VERIFY_SELECTOR,
  GLAUX_SLH_VERIFIER_SELECTOR,
  SLH_DSA_SHA2_128S_PARAMS,
  decodeErc7913VerifyReturn,
  decodeVerifyPureReturn,
  encodeErc7913Signer,
  encodeErc7913VerifyCalldata,
  encodeVerifyMessage32Calldata,
  encodeVerifyPureCalldata,
} from "./calldata.js";
export type { BytesLike, Hex } from "./calldata.js";
export {
  GLAUX_SLH_VERIFIER_CREATION_BYTECODE,
  GLAUX_SLH_VERIFIER_RUNTIME_BYTECODE,
} from "./artifact.generated.js";

type BytesInput<Name extends string> = {
  readonly name: Name;
  readonly type: "bytes";
  readonly internalType: "bytes";
};

export declare const GLAUX_SLH_VERIFIER_ABI: readonly [
  {
    readonly type: "function";
    readonly name: "verifyPure";
    readonly inputs: readonly [
      BytesInput<"pk">,
      BytesInput<"ctx">,
      BytesInput<"m">,
      BytesInput<"sig">,
    ];
    readonly outputs: readonly [{
      readonly name: "";
      readonly type: "bool";
      readonly internalType: "bool";
    }];
    readonly stateMutability: "view";
  },
  {
    readonly type: "error";
    readonly name: "Sha256PrecompileFailed";
    readonly inputs: readonly [];
  },
];

export declare const GLAUX_SLH_VERIFIER_RUNTIME_CODEHASH:
  "0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039";
export declare const GLAUX_SLH_VERIFIER_CREATION_CODEHASH:
  "0x5dd33a37df505e72331e54c5802107c09b5c865840d23e89fcf3ec75cd8b228c";
export declare const GLAUX_SLH_VERIFIER_RUNTIME_SIZE: 2058;
export declare const GLAUX_SLH_VERIFIER_CREATION_SIZE: 2086;

export declare const CANONICAL_CANDIDATE_ADDRESS: "0x8E54Ce06A80620061bf0c54251F5F888b800CAf9";
export declare const TESTNET_CANDIDATE_CHAIN_IDS: readonly [11155111, 421614, 84532, 11155420];
