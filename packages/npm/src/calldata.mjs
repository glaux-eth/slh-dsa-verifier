export const GLAUX_SLH_VERIFIER_SELECTOR = "0x3187b2d4";

export const SLH_DSA_SHA2_128S_PARAMS = Object.freeze({
  pkBytes: 32,
  sigBytes: 7856,
  maxContextBytes: 255,
});

const WORD_BYTES = 32;
const WORD_HEX_LENGTH = WORD_BYTES * 2;

function normalizeHex(value, name) {
  if (typeof value === "string") {
    if (!value.startsWith("0x")) {
      throw new TypeError(`${name} must start with 0x`);
    }
    const hex = value.slice(2);
    if (hex.length % 2 !== 0 || /[^0-9a-f]/i.test(hex)) {
      throw new TypeError(`${name} must contain an even number of hexadecimal digits`);
    }
    return hex.toLowerCase();
  }
  if (value instanceof Uint8Array) {
    if (value.buffer?.detached === true) {
      throw new TypeError(`${name} must not use a detached buffer`);
    }
    if (value.length === 0) {
      // Validate zero-length views on runtimes without ArrayBuffer.prototype.detached.
      Uint8Array.prototype.values.call(value);
      return "";
    }
    let hex = "";
    for (let i = 0; i < value.length; i += 1) {
      hex += value[i].toString(16).padStart(2, "0");
    }
    return hex;
  }
  throw new TypeError(`${name} must be a 0x-prefixed hex string or Uint8Array`);
}

function requireByteLength(hex, name, bytes) {
  if (hex.length !== bytes * 2) {
    throw new RangeError(`${name} must be exactly ${bytes} bytes`);
  }
}

function word(value) {
  return value.toString(16).padStart(WORD_HEX_LENGTH, "0");
}

export function encodeVerifyPureCalldata(publicKey, context, message, signature) {
  const { pkBytes, sigBytes, maxContextBytes } = SLH_DSA_SHA2_128S_PARAMS;
  const keyHex = normalizeHex(publicKey, "publicKey");
  requireByteLength(keyHex, "publicKey", pkBytes);
  const contextHex = normalizeHex(context, "context");
  if (contextHex.length > maxContextBytes * 2) {
    throw new RangeError(`context must be at most ${maxContextBytes} bytes`);
  }
  const signatureHex = normalizeHex(signature, "signature");
  requireByteLength(signatureHex, "signature", sigBytes);
  const messageHex = normalizeHex(message, "message");

  const args = [keyHex, contextHex, messageHex, signatureHex];
  const head = [];
  const tail = [];
  // ABI offsets start immediately after the selector.
  let offset = args.length * WORD_BYTES;
  for (const hex of args) {
    const paddedLength = Math.ceil(hex.length / WORD_HEX_LENGTH) * WORD_HEX_LENGTH;
    head.push(word(offset));
    tail.push(word(hex.length / 2), hex.padEnd(paddedLength, "0"));
    offset += WORD_BYTES + paddedLength / 2;
  }

  return GLAUX_SLH_VERIFIER_SELECTOR + head.join("") + tail.join("");
}

export function encodeVerifyMessage32Calldata(publicKey, message32, signature) {
  const messageHex = normalizeHex(message32, "message32");
  requireByteLength(messageHex, "message32", 32);
  return encodeVerifyPureCalldata(publicKey, "0x", `0x${messageHex}`, signature);
}

export function decodeVerifyPureReturn(returnData) {
  const hex = normalizeHex(returnData, "returnData");
  requireByteLength(hex, "returnData", WORD_BYTES);
  if (hex === word(0)) return false;
  if (hex === word(1)) return true;
  throw new RangeError("returnData must encode a canonical ABI bool (0 or 1)");
}
